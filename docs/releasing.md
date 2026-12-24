# Releasing user-service

Releases for this service are container images with immutable revision tags, a moving `latest` tag on `main`, and authorized stable version tags. There is no Python package, wheel, or prepared-snapshot distribution.

- Each successful `main` push publishes `runtime:sha-<git-revision>` and advances `runtime:latest` when that revision is still the tip of `main`.
- Production/stable uses an explicit `vMAJOR.MINOR.PATCH` Git tag and matching `runtime:<version>` image after qualification and compatibility checks.

Public container publication and the remaining Apache repositories are tracked in [FyberLabs/infra#993](https://github.com/FyberLabs/infra/issues/993).

Pull-request and `main` checks still build and test the source, including any clean-source or secret scan already in those jobs, and then discard temporary distribution files. They do not retain or publish package artifacts.

The owner stable runtime workflow verifies the requested version tag, a successful
qualification run for that source, and [release compatibility](release-policy.md)
before publishing the OCI version.

## Azure registry configuration

Set `ACR_NAME` in the `user-azure-release` GitHub environment
before publishing. Use the registry name alone, without `.azurecr.io` or an image
path. Publication stops if the name is missing or malformed.
