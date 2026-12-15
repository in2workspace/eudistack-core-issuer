<div align="center">

<h1>Credential Issuer</h1>
<span>by </span><a href="https://in2.es">in2.es</a>
<p><p>

[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=in2workspace_eudistack-core-issuer&metric=alert_status)](https://sonarcloud.io/dashboard?id=in2workspace_eudistack-core-issuer)

[![Bugs](https://sonarcloud.io/api/project_badges/measure?project=in2workspace_eudistack-core-issuer&metric=bugs)](https://sonarcloud.io/summary/new_code?id=in2workspace_eudistack-core-issuer)
[![Vulnerabilities](https://sonarcloud.io/api/project_badges/measure?project=in2workspace_eudistack-core-issuer&metric=vulnerabilities)](https://sonarcloud.io/dashboard?id=in2workspace_eudistack-core-issuer)
[![Security Rating](https://sonarcloud.io/api/project_badges/measure?project=in2workspace_eudistack-core-issuer&metric=security_rating)](https://sonarcloud.io/dashboard?id=in2workspace_eudistack-core-issuer)
[![Code Smells](https://sonarcloud.io/api/project_badges/measure?project=in2workspace_eudistack-core-issuer&metric=code_smells)](https://sonarcloud.io/summary/new_code?id=in2workspace_eudistack-core-issuer)
[![Lines of Code](https://sonarcloud.io/api/project_badges/measure?project=in2workspace_eudistack-core-issuer&metric=ncloc)](https://sonarcloud.io/dashboard?id=in2workspace_eudistack-core-issuer)

[![Coverage](https://sonarcloud.io/api/project_badges/measure?project=in2workspace_eudistack-core-issuer&metric=coverage)](https://sonarcloud.io/summary/new_code?id=in2workspace_eudistack-core-issuer)
[![Duplicated Lines (%)](https://sonarcloud.io/api/project_badges/measure?project=in2workspace_eudistack-core-issuer&metric=duplicated_lines_density)](https://sonarcloud.io/summary/new_code?id=in2workspace_eudistack-core-issuer)
[![Reliability Rating](https://sonarcloud.io/api/project_badges/measure?project=in2workspace_eudistack-core-issuer&metric=reliability_rating)](https://sonarcloud.io/dashboard?id=in2workspace_eudistack-core-issuer)
[![Maintainability Rating](https://sonarcloud.io/api/project_badges/measure?project=in2workspace_eudistack-core-issuer&metric=sqale_rating)](https://sonarcloud.io/dashboard?id=in2workspace_eudistack-core-issuer)
[![Technical Debt](https://sonarcloud.io/api/project_badges/measure?project=in2workspace_eudistack-core-issuer&metric=sqale_index)](https://sonarcloud.io/summary/new_code?id=in2workspace_eudistack-core-issuer)

</div>

# Introduction
Credential Issuer is a service that allows to generate verifiable credentials. It is designed to be used in a decentralized identity ecosystem, where users can generate the emission of verifiable credentials and store them using the Wallet Server service.

# Architecture
The Issuer solution includes the requested features described in the technical specification [OpenID4VCI DOME profile](https://dome-marketplace.github.io/OpenID4VCI-DOMEprofile/openid-4-verifiable-credential-issuance-wg-draft.html) (Issuer-initiated flow)

# Functionalities
- Issuance of LEAR Credential Employee
- Deferred credential emission
- pre-authorized code flow with PIN
- Persistence of emitted credentials in ddb
- Retrieval and management of emitted credentials
- Sign Credentials using a Remote DSS
# Installation

We offer Docker images of the necessary components to run the solution.
You can follow the instruction to instance the necessary components and the necessary configurations of each one to sucessfully run/deploy the Issuer.

## Dependencies
To utilize the Credential Issuer, you will need the following components:

- **Issuer-UI**
- **Issuer-API**
- **Postgres Database**
- **Issuer Keycloak Plugin**
- **SMTP Email Server**

For each dependency, you can refer to their respective repositories for detailed setup instructions.

### Issuer UI
Issuer UI is the user interface for the Credential Issuer.
Refer to the [Issuer UI Documentation](https://github.com/in2workspace/in2-issuer-ui) for more information on configuration variables.

### Issuer API
The Server application of the Issuer needs key environment variables to be configured
##### Database
- SPRING_R2DBC_URL
- SPRING_R2DBC_USERNAME
- SPRING_R2DBC_PASSWORD
- SPRING_FLYWAY_URL
- SPRING_FLYWAY_USER
- SPRING_FLYWAY_PASSWORD

Since 3.19.0 the database needs the platform users and a role per tenant: the pool connects as `eudistack_app_user`, the tenant schemas are migrated as `eudistack_flyway_user`, and each tenant of `public.tenant_registry` has its `role_tenant_<slug>`. `src/test/resources/db/it/platform-users.sql` shows the grants; the local stack of `eudistack-platform-dev` creates them.
##### SMTP Email Server
- SPRING_MAIL_HOST
- SPRING_MAIL_PORT
- SPRING_MAIL_USERNAME
- SPRING_MAIL_PASSWORD
- SPRING_MAIL_PROPERTIES_MAIL_SMTP_AUTH
- SPRING_MAIL_PROPERTIES_MAIL_SMTP_STARTTLS_ENABLE
- SPRING_MAIL_PROPERTIES_MAIL_SMTP_SSL_TRUST
##### Authorization Server (Keycloak)
- AUTH_SERVER_EXTERNAL_DOMAIN
- AUTH_SERVER_INTERNAL_DOMAIN
- AUTH_SERVER_REALM: name of the keycloak realm
- AUTH_SERVER_CLIENT_CLIENT_ID: client of the dedicated user for M2M communication
- AUTH_SERVER_CLIENT_USERNAME: dedicated user for M2M communication
- AUTH_SERVER_CLIENT_PASSWORD
##### API
- API_EXTERNAL_DOMAIN
- API_CACHE_LIFETIME_CREDENTIAL_OFFER: duration in minutes of the Credential Offer
- REMOTE_SIGNATURE_EXTERNAL_DOMAIN: 
##### Idempotency and volume limits (EUD-269)
- ISSUER_IDEMPOTENCY_SECRET: required, at least 32 bytes, the same on every instance (in AWS from SSM, `/eudistack/<env>/config/apps/issuer-core/ISSUER_IDEMPOTENCY_SECRET`). The idempotency keys and volume counters are kept with it; the issuer does not start without it.
- ISSUER_IDEMPOTENCY_SECRET_ID: id of that secret, 1 to 255 (default 1)
- ISSUER_IDEMPOTENCY_PREVIOUS_SECRET / ISSUER_IDEMPOTENCY_PREVIOUS_SECRET_ID: optional, the secret before a rotation, kept for the 24 hours of the retention
#### Example of a typical configuration:
```bash
docker run -d \
  --name issuer-api \
  -e SPRING_R2DBC_URL=r2dbc:postgresql://issuer-postgres:5432/issuer \
  -e SPRING_R2DBC_USERNAME=eudistack_app_user \
  -e SPRING_R2DBC_PASSWORD=change-me \
  -e SPRING_FLYWAY_URL=jdbc:postgresql://issuer-postgres:5432/issuer \
  -e SPRING_FLYWAY_USER=eudistack_flyway_user \
  -e SPRING_FLYWAY_PASSWORD=change-me \
  -e SPRING_MAIL_HOST=smtp.example.com \
  -e SPRING_MAIL_PORT=1025 \
  -e SPRING_MAIL_USERNAME=example@example.com \
  -e SPRING_MAIL_PASSWORD=password \
  -e SPRING_MAIL_PROPERTIES_MAIL_SMTP_AUTH=true \
  -e SPRING_MAIL_PROPERTIES_MAIL_SMTP_STARTTLS_ENABLE=true \
  -e SPRING_MAIL_PROPERTIES_MAIL_SMTP_SSL_TRUST=smtp.example.com \
  -e API_EXTERNAL_DOMAIN=http://issuer-api-external.com \
  -e API_CACHE_LIFETIME_CREDENTIAL_OFFER=10 \
  -e AUTH_SERVER_EXTERNAL_DOMAIN=https://keycloak-external.com \
  -e AUTH_SERVER_INTERNAL_DOMAIN=http://issuer-keycloak:8080 \
  -e AUTH_SERVER_REALM=CredentialIssuer \
  -e AUTH_SERVER_CLIENT_CLIENT_ID=oidc4vci-wallet-client \
  -e AUTH_SERVER_CLIENT_USERNAME=user \
  -e AUTH_SERVER_CLIENT_PASSWORD=user \
  -e ISSUER_UI_EXTERNAL_DOMAIN=http://localhost:4201 \
  -e REMOTE_SIGNATURE_EXTERNAL_DOMAIN=http://remote-dss.com \
  -e ISSUER_IDEMPOTENCY_SECRET="$(openssl rand -base64 48)" \
  -p 8081:8080 \
  in2workspace/issuer-api:v1.1.0-SNAPSHOT
```

### Postgres Database
Postgres is used as the database for the Issuer API.
You can find more information in the [official documentation](https://www.postgresql.org/docs/).
#### Example of a typical configuration:
```bash
docker run -d \
  --name issuer-postgres \
  -e POSTGRES_DB=issuer \
  -e POSTGRES_USER=postgres \
  -e POSTGRES_PASSWORD=postgres \
  -p 5434:5432 \
  -v postgres_data:/var/lib/postgresql/issuer-api-data \
  postgres:16.3
```

### Issuer Keycloak Plugin
Keycloak is used for identity and access management, as well as for other OpenID4VCI DOME profile requirements.
It's an implementation of the official quay.io keycloak image with a custom layer.
Refer to the [Keycloak Plugin Documentation](https://github.com/in2workspace/in2-keycloak-extension) for more information on setup and configuration variables.

### SMTP Email Server
An SMTP Email Server of your choice. It must support StartTLS for a secure connection.

### Email branding
Transactional emails take their branding from `email-branding.yaml` (bound to `email-branding.*`): the bundled classpath file, or the file `EMAIL_BRANDING_PATH` points to, which replaces it entirely. Support and knowledge-base URLs a tenant does not define are taken from `default`. The logo and the header background show only when the tenant's block sets `logo: true` / `header-background: true` (independently, no fallback); social links (`github`, `linkedin`) only when the tenant lists them. Tenants without a block get the default links and no images or social links. Images follow a fixed naming convention and are served from `eudistack-platform-assets`: `<assets-base-url>/<tenant-id>/email/logo.png` and `<assets-base-url>/<tenant-id>/email/header-bg.png` (exactly 640x190px). The warning and social icons ship with the app.

To brand a new tenant: upload its images to `tenants/<tenant-id>/email/` in `eudistack-platform-assets` and add the tenant's block, with the flags of the images it has, to the environment's `email-branding.yaml`.

| Variable / key | Purpose |
|---|---|
| `EMAIL_ASSETS_BASE_URL` | Tenant-assets root of the environment (`email-branding.assets-base-url`). Required, no default: set per environment by `eudistack-platform-iac` (DEV: `https://sandbox.dev.eudistack.net/assets/tenants`) and locally by `local-env/compose.yaml`, which also points to DEV because local SMTP sends real emails and external mail clients cannot load images from `127.0.0.1.nip.io`. Startup fails if it is missing. |
| `EMAIL_BRANDING_PATH` | Location of the environment's email branding file, e.g. `file:/etc/eudistack/issuer/email-branding.yaml`. Unset: the bundled `email-branding.yaml`. |
| `environmentLabel` (in `tenants-custom-domains.yaml`, per entry) | Optional `SBX` / `Dev` / `Dev2`: prefixes `[label] ` to the credential-offer email subject when the request arrives through that entry's issuer host. Omit it in production. |

## Understanding the Configuration
Each component has its own set of environment variables that need to be configured to run the service successfully. The key variables are highlighted in their respective sections above or in the linked documentation.

## Contribution

### How to contribute
If you want to contribute to this project, please read the [CONTRIBUTING.md](CONTRIBUTING.md) file.

## License
This project is licensed under the Apache License 2.0 — see the [LICENSE](LICENSE) file for details.

## Project/Component Status
This project is currently in development.

## Contact
For any inquiries or further information, feel free to reach out to us:

- **Email:** [In2 Dome Support](mailto:domesupport@in2.es)
- **Name:** IN2, Ingeniería de la Información
- **Website:** [https://in2.es](https://in2.es)

## Acknowledgments
This project is part of the IN2 strategic R&D, which has received funding from the [DOME](https://dome-marketplace.eu/) project within the European Union’s Horizon Europe Research and Innovation program under the Grant Agreement No. 101084071.
