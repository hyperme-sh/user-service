"""Scoped person and organization reconciliation; callers own the transaction."""
import json
import os
import uuid
from sqlalchemy import text
from user_service._startup_contract import TEST_ISSUER, validate, fingerprint, InvalidBinding
from controlplane_tenancy.tenant_guc import set_current_tenant_id_guc


class StartupConflict(ValueError):
    pass


def external_key(config):
    binding = config['binding']
    if 'oidc' in binding:
        return 'oidc:startup-nightly:' + binding['oidc']['subject']
    return 'entra:' + binding['entra']['tenant_id'] + ':' + binding['entra']['object_id']


SITE_ISSUER = 'https://auth.hyperme.sh/realms/controlplane'


def site_owner(config):
    return config['binding'].get('entra', {}).get('broker') == 'microsoft-hyperme'


def require_site_owner(config, subject, mapping):
    binding = config['binding']
    if (not site_owner(config) or fingerprint(config) != mapping or not uuid.UUID(subject).int
            or str(uuid.UUID(subject)) != subject or config['owner']['network_id'] != 'hyperme.sh'
            or config['owner']['broker'] != {'issuer': SITE_ISSUER, 'audience': 'controlplane-frontend'}
            or set(binding['organizations']) != {'fyberlabs'}
            or binding['organizations']['fyberlabs']['roles'] != ['owner']
            or any(binding['platform_admin'].values()) or binding['keycloak_admin']['enabled']):
        raise StartupConflict('Expected the verified production FyberLabs owner')


def person_plan(config, binding, people, *, verified_subject=None):
    """Pure conflict rules; email detects conflicts but never selects an identity."""
    config=validate(config)
    if binding and not stored_mapping_matches(config, binding):
        raise StartupConflict('Configured startup mapping differs')
    if len(people) > 1: raise StartupConflict('Multiple person bindings conflict')
    person = people[0] if people else None
    if person:
        if person.get('keycloak_sub') and len(person['keycloak_sub'])>250:
            raise StartupConflict('Existing broker subject exceeds startup policy storage')
        existing_subject = person.get('keycloak_sub')
        portal_login = (verified_subject is not None and binding is None and existing_subject == verified_subject
                        and person['sso_provider_id'] == SITE_ISSUER)
        if verified_subject is not None and existing_subject not in (None, verified_subject):
            raise StartupConflict('Verified subject conflicts with existing person')
        if ((person['sso_provider_id'] != external_key(config) and not portal_login)
                or not person['is_active'] or person['deleted_at'] is not None or
                person['email'].lower() != config['owner']['profile']['email'].lower()):
            raise StartupConflict('Person ' + str(person['id']) + ' conflicts with configured external_binding')
        oidc = config['binding'].get('oidc')
        if oidc is not None and (str(person['id']) != oidc['broker_subject']
                                 or person.get('keycloak_sub') not in (None, oidc['broker_subject'])):
            raise StartupConflict('Person differs from the synthetic broker subject')
        if binding and str(binding['user_id']) != str(person['id']):
            raise StartupConflict('Configured person differs from stored mapping')
    elif binding:
        raise StartupConflict('Configured person is missing')
    return person


async def one(db, sql, parameters):
    return (await db.execute(text(sql), parameters)).mappings().one_or_none()


def config_with_stored_sea(config, binding):
    """Return the configured envelope carrying the stored SEA public key."""
    config = validate(config)
    stored_sea = binding['sea_public_key']
    if stored_sea == config['binding']['sea_public_key']:
        return config
    from user_service._startup_contract import binding_fingerprint
    previous = json.loads(json.dumps(config))
    previous['binding']['sea_public_key'] = stored_sea
    previous['binding_sha256'] = binding_fingerprint(previous['binding'])
    return validate(previous)


def stored_mapping_matches(config, binding):
    """Accept the stored owner mapping when only the configured SEA key differs."""
    stored = binding['mapping_sha256']
    if stored == fingerprint(config):
        return True
    try:
        return stored == fingerprint(config_with_stored_sea(config, binding))
    except (InvalidBinding, KeyError, TypeError):
        return False


async def refresh_stored_sea(db, config, binding):
    """Refresh a SEA-only difference in the caller's locked transaction."""
    if binding is None or binding['mapping_sha256'] == fingerprint(config):
        return
    if not stored_mapping_matches(config, binding):
        return
    await db.execute(text("""UPDATE startup_identity_bindings
        SET sea_public_key=:sea, mapping_sha256=:mapping WHERE tenant_id=:tenant"""),
        {'tenant': uuid.UUID(config['owner']['tenant_id']), 'sea': config['binding']['sea_public_key'],
         'mapping': fingerprint(config)})


async def prepare_scope(db, config):
    config=validate(config)
    if TEST_ISSUER in (config['owner']['broker']['issuer'], os.getenv('KEYCLOAK_ISSUER')):
        raise StartupConflict('TEST startup requires Plane')
    if any(o['tenant_id'] != config['owner']['tenant_id'] for o in config['binding']['organizations'].values()):
        raise StartupConflict('Organization scopes must belong to the configured owner tenant')
    tenant = uuid.UUID(config['owner']['tenant_id'])
    await set_current_tenant_id_guc(db, tenant)
    await db.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:key,0))"),
                     {'key':'startup-user:' + str(tenant)})
    active = await db.scalar(text('SELECT EXISTS(SELECT 1 FROM tenants WHERE id=:tenant AND is_active)'), {'tenant':tenant})
    network = await db.scalar(text('SELECT network_id FROM authority_tenants WHERE tenant_id=:tenant'), {'tenant':tenant})
    if not active or network != config['owner']['network_id']:
        raise StartupConflict('Configured tenant/network is unavailable')
    return tenant


async def reconcile(db, config, *, verified_subject=None, verified_mapping=None):
    config=validate(config)
    if verified_subject is not None:
        require_site_owner(config, verified_subject, verified_mapping)
    tenant = await prepare_scope(db, config)
    params = {'tenant':tenant, 'external':external_key(config), 'email':config['owner']['profile']['email'].lower()}
    binding = await one(db, 'SELECT * FROM startup_identity_bindings WHERE tenant_id=:tenant FOR UPDATE', params)
    if verified_subject is not None:
        if binding and binding['broker_subject'] not in (None, verified_subject):
            raise StartupConflict('Stored owner has a different broker subject')
        await db.execute(text('SELECT pg_advisory_xact_lock(hashtextextended(:subject,0))'), {'subject': verified_subject})
        from user_service.scoped_authority import scope
        async with scope(db):
            profiles = (await db.execute(text('''SELECT keycloak_sub,is_active,deleted_at,sso_provider_id
                FROM users WHERE tenant_id IS NULL AND (keycloak_sub=:subject OR lower(email)=:email)
                FOR UPDATE'''), {'subject': verified_subject, 'email': params['email']})).mappings().all()
            if profiles and (len(profiles) != 1 or profiles[0]['keycloak_sub'] != verified_subject
                             or not profiles[0]['is_active'] or profiles[0]['deleted_at'] is not None
                             or profiles[0]['sso_provider_id'] not in (None, SITE_ISSUER)):
                raise StartupConflict('Existing platform owner conflicts')
            if await db.scalar(text('SELECT EXISTS(SELECT 1 FROM identity_retirements WHERE subject=:subject)'),
                               {'subject': verified_subject}):
                raise StartupConflict('Verified owner subject was retired')
    elif site_owner(config) and (not binding or not binding['broker_subject']):
        raise StartupConflict('Verified site owner reconciliation required')
    params['verified'] = verified_subject
    people = (await db.execute(text('''SELECT id,email,sso_provider_id,is_active,deleted_at,keycloak_sub
        FROM users WHERE tenant_id=:tenant AND (lower(email)=:email OR sso_provider_id=:external
            OR keycloak_sub=:verified) FOR UPDATE'''), params)).mappings().all()
    person = person_plan(config, binding, people, verified_subject=verified_subject)
    await refresh_stored_sea(db, config, binding)
    oidc = config['binding'].get('oidc')
    if person is None:
        params['user'] = uuid.UUID(oidc['broker_subject']) if oidc else uuid.uuid4()
        await db.execute(text('''INSERT INTO users (id,tenant_id,first_name,last_name,email,gender,is_active,sso_provider_id,keycloak_sub)
            VALUES (:user,:tenant,'Configured','Operator',:email,'unspecified',true,:external,:verified)'''), params)
        subject = verified_subject
    else:
        params['user'] = person['id']
        subject = verified_subject or person['keycloak_sub']
        if verified_subject and (person['keycloak_sub'] is None or person['sso_provider_id'] != params['external']):
            await db.execute(text('''UPDATE users SET keycloak_sub=:verified, sso_provider_id=:external
                WHERE tenant_id=:tenant AND id=:user'''), params)
    if binding is None:
        values = {**params, 'mapping': fingerprint(config), 'sea': config['binding']['sea_public_key'],
                  'subject': subject}
        if oidc:
            await db.execute(text("""INSERT INTO startup_identity_bindings
                (tenant_id,user_id,oidc_upstream_subject,mapping_sha256,sea_public_key,broker_subject)
                VALUES (:tenant,:user,:upstream,:mapping,:sea,:subject)"""),
                {**values, 'upstream': uuid.UUID(oidc['subject'])})
        else:
            entra = config['binding']['entra']
            await db.execute(text("""INSERT INTO startup_identity_bindings
                (tenant_id,user_id,entra_tenant_id,entra_account_id,mapping_sha256,sea_public_key,broker_subject)
                VALUES (:tenant,:user,:entra_tenant,:entra_account,:mapping,:sea,:subject)"""),
                {**values, 'entra_tenant': uuid.UUID(entra['tenant_id']),
                 'entra_account': uuid.UUID(entra['object_id'])})
    elif verified_subject and binding['broker_subject'] is None:
        await db.execute(text('''UPDATE startup_identity_bindings SET broker_subject=:verified
            WHERE tenant_id=:tenant AND user_id=:user'''), params)
    elif binding['broker_subject'] != subject:
        raise StartupConflict('Stored broker subject differs from person')
    organizations = []
    for slug, declared in sorted(config['binding']['organizations'].items()):
        roles = declared['roles']
        params['org'] = uuid.UUID(declared['organization_id'])
        params['role'] = 'admin' if 'admin' in roles else 'member'
        params['slug'] = slug
        existing = await one(db, '''SELECT o.id,o.legal_name FROM startup_organizations s JOIN organizations o
            ON o.id=s.organization_id AND o.tenant_id=s.tenant_id WHERE s.tenant_id=:tenant AND s.slug=:slug''', params)
        if existing is None:
            if binding is not None: raise StartupConflict('Stored startup organization is missing')
            conflict = await db.scalar(text('SELECT id FROM organizations WHERE tenant_id=:tenant AND (legal_name=:slug OR id=:org)'), params)
            if conflict: raise StartupConflict('Organization ' + str(conflict) + ' has no matching startup binding')
            await db.execute(text('INSERT INTO organizations(id,tenant_id,legal_name) VALUES (:org,:tenant,:slug)'), params)
            await db.execute(text('INSERT INTO startup_organizations VALUES (:tenant,:slug,:org)'), params)
            await db.execute(text("INSERT INTO organization_memberships(tenant_id,organization_id,user_id,role) VALUES (:tenant,:org,:user,:role)"), params)
            if 'owner' in roles:
                await db.execute(text('INSERT INTO startup_organization_owners VALUES (:tenant,:org,:user)'), params)
        else:
            if existing['legal_name'] != slug or str(existing['id']) != declared['organization_id']: raise StartupConflict('Startup organization label differs')
            params['org'] = existing['id']
            member = await one(db, '''SELECT m.role,m.enabled,EXISTS(SELECT 1 FROM startup_organization_owners o
                WHERE o.tenant_id=m.tenant_id AND o.organization_id=m.organization_id AND o.user_id=m.user_id) AS owner
                FROM organization_memberships m WHERE m.tenant_id=:tenant AND m.organization_id=:org AND m.user_id=:user''', params)
            if not member or member['role'] != params['role'] or not member['enabled'] or member['owner'] != ('owner' in roles):
                raise StartupConflict('Startup membership differs from configured owner/admin grants')
        if set(config['binding']['organizations']) == {'fyberlabs'}:
            host_owner = await one(db, '''SELECT organization_id FROM authority_host_owners
                WHERE tenant_id=:tenant AND user_id=:user FOR UPDATE''', params)
            if host_owner and host_owner['organization_id'] != params['org']:
                raise StartupConflict('Configured FyberLabs host organization conflicts')
            if host_owner is None:
                if binding is not None:
                    raise StartupConflict('Stored FyberLabs host organization is missing')
                await db.execute(text('''INSERT INTO authority_host_owners (tenant_id,organization_id,user_id)
                    VALUES (:tenant,:org,:user)'''), params)
        organizations.append({'slug':slug, 'id':str(params['org']), 'tenant_id':str(tenant), 'roles':roles})
    return {'schema_version':1, 'mapping_sha256':fingerprint(config), 'person_id':str(params['user']),
            'tenant_id':str(tenant), 'network_id':config['owner']['network_id'], 'organizations':organizations,
            'broker_subject':subject, 'status':'reconciled'}


async def bind_broker(db, config, subject):
    tenant = await prepare_scope(db, config)
    binding = await one(db, 'SELECT * FROM startup_identity_bindings WHERE tenant_id=:tenant FOR UPDATE', {'tenant':tenant})
    if not binding or not stored_mapping_matches(config, binding):
        raise StartupConflict('Reconciled person required before broker binding')
    await refresh_stored_sea(db, config, binding)
    # Auth may establish only the chosen opaque person subject; existing subjects
    # are preserved, never replaced through a replay or email match.
    if site_owner(config) and not binding['broker_subject']:
        raise StartupConflict('Verified site owner reconciliation required')
    expected = binding['broker_subject'] or str(binding['user_id'])
    if subject != expected: raise StartupConflict('Broker subject conflicts with configured person')
    person = await one(db, 'SELECT keycloak_sub FROM users WHERE id=:user AND tenant_id=:tenant FOR UPDATE',
                       {'user':binding['user_id'],'tenant':tenant})
    if not person or person['keycloak_sub'] not in (None,subject):
        raise StartupConflict('Person broker link conflicts')
    await db.execute(text('UPDATE users SET keycloak_sub=:subject WHERE id=:user AND tenant_id=:tenant'),
                     {'subject':subject,'user':binding['user_id'],'tenant':tenant})
    await db.execute(text('UPDATE startup_identity_bindings SET broker_subject=:subject WHERE tenant_id=:tenant'),
                     {'subject':subject,'tenant':tenant})
    return {'schema_version':1, 'mapping_sha256':fingerprint(config), 'person_id':str(binding['user_id']),
            'broker_subject':subject, 'status':'bound'}


async def active_startup_person(db, tenant, subject):
    """The configured person is one tenant row, not a second platform user.

    A disabled existing platform identity still denies access. This fallback
    establishes identity only; memberships and bans remain checked by callers.
    """
    import os
    from pathlib import Path
    from user_service._startup_contract import load
    from user_service.scoped_authority import scope
    if os.environ.get('STARTUP_IDENTITY_ENABLED') != '1' or not subject:
        return False
    try:
        config = load(Path(os.environ.get('STARTUP_IDENTITY_CONFIG_FILE','')))
    except (ValueError,OSError):
        return False
    if str(tenant) != config['owner']['tenant_id']: return False
    async with scope(db):
        platform = (await db.execute(text('SELECT is_active,deleted_at FROM users WHERE tenant_id IS NULL AND keycloak_sub=:subject'), {'subject':subject})).mappings().all()
        if len(platform)>1 or (platform and (not platform[0]['is_active'] or platform[0]['deleted_at'] is not None)): return False
    async with scope(db,tenant):
        rows = (await db.execute(text("""SELECT b.mapping_sha256, b.sea_public_key FROM startup_identity_bindings b
            JOIN users u ON u.id=b.user_id AND u.tenant_id=b.tenant_id
            WHERE b.tenant_id=:tenant AND b.broker_subject=:subject
            AND u.keycloak_sub=:subject AND u.sso_provider_id=:external AND u.is_active AND u.deleted_at IS NULL"""),
            {'tenant':tenant,'subject':subject,'external':external_key(config)})).mappings().all()
        return len(rows) == 1 and stored_mapping_matches(config, rows[0])


async def startup_scope_identity(db,tenant,subject):
    if not await active_startup_person(db,tenant,subject):return None
    from user_service.scoped_authority import scope
    async with scope(db,tenant):
        row=await one(db,'SELECT user_id FROM startup_identity_bindings WHERE tenant_id=:tenant AND broker_subject=:subject',
                      {'tenant':tenant,'subject':subject})
        if not row:return None
        # active_startup_person already accepted this row; report the configured
        # envelope's fingerprint so a pending SEA-only refresh is not exposed.
        import os
        from pathlib import Path
        from user_service._startup_contract import load
        config=load(Path(os.environ.get('STARTUP_IDENTITY_CONFIG_FILE','')))
        return (row['user_id'],'startup-v1',fingerprint(config))


async def startup_organization_member(db, tenant, organization, subject):
    """Read only the configured startup binding reconciled in this database."""
    from user_service.scoped_authority import actor_active, scope

    if not await actor_active(db, tenant, subject):
        return None
    async with scope(db, tenant):
        return await one(db, """
            SELECT m.user_id, m.role, m.can_purchase_leases
            FROM startup_identity_bindings b
            JOIN startup_organizations o ON o.tenant_id=b.tenant_id
            JOIN organization_memberships m ON m.tenant_id=b.tenant_id
              AND m.organization_id=o.organization_id AND m.user_id=b.user_id
            JOIN users u ON u.id=b.user_id AND u.tenant_id=b.tenant_id
            WHERE b.tenant_id=:tenant AND b.broker_subject=:subject
              AND o.organization_id=:organization AND m.enabled
              AND u.keycloak_sub=:subject AND u.is_active AND u.deleted_at IS NULL
        """, {"tenant": tenant, "organization": organization, "subject": subject})
