---
name: cas-overlay-services
description: Register or change applications in CAS by writing service definitions (CAS, SAML2 service providers, OpenID Connect and OAuth clients) for this overlay's CAS version, and check them before CAS loads them.
---

# Service definitions

CAS only answers applications it knows. Each application is a service definition, usually a JSON file read by the JSON
service registry: from the directory `cas.service-registry.json.location` names in `cas.properties`, or from
`src/main/resources/services` in the overlay when that setting is absent. When the overlay uses another registry (a
database, LDAP, Git and so on), follow its documentation page instead of writing files.

## Write a definition

1. Find the documentation of this CAS version (see `AGENTS.md`) and read:
   - `services/Service-Management.html` for the common fields and policies,
   - `services/JSON-Service-Management.html` for file naming and reloading,
   - the page of the protocol: `authentication/OIDC-Authentication-Clients.html` for OpenID Connect,
     `authentication/OAuth-Authentication-Clients.html` for OAuth and `services/SAML2-Service-Management.html` for SAML2.
   Each page also has a Markdown copy, at the same address ending in `.md`.
   Use only the fields these pages describe for this version.
2. The `@class` field names the kind of application, such as `org.apereo.cas.services.CasRegisteredService`,
   `org.apereo.cas.services.OidcRegisteredService`, `org.apereo.cas.support.oauth.services.OAuthRegisteredService` or
   `org.apereo.cas.support.saml.services.SamlRegisteredService`.
   The module of that kind must be in `build.gradle`.
3. `id` is a number unique across all definitions; read the existing files and pick one that is not used.
   `name` is a short name without characters that are invalid in file names. Name the file `<name>-<id>.json`.
4. `serviceId` is a regular expression matched against the address the application sends, written as a JSON string:
   start it with `^`, escape dots (`^https://app[.]example[.]org/.*`) and match only the application's own addresses. An
   expression that is too broad, such as `.*` or `^https://.*`, lets any site use CAS: never write one unless the person
   asks for it knowingly.
5. Collections keep their type, as in the documentation:
   `"scopes": ["java.util.HashSet", ["openid", "profile"]]`.
6. Secrets in a definition, such as an OpenID Connect client secret, do not belong in files under source control. Leave a
   placeholder and tell the person where the real value goes.
7. Pretty-print the JSON, indented like the existing definitions.

## Check it

- The file parses (`jq . <file>`), its `id` is unique, and its `serviceId` compiles as a regular expression and matches
  the application's real address but not unrelated ones.
- The JSON registry reloads changed files in an external directory on its own; definitions under `src/main/resources`
  need a rebuild. Read the CAS log for errors about the file, then try a login to the
  application (`/cas/login?service=<address>`).
