---
name: cas-overlay-settings
description: Find, add, change or explain CAS settings in this overlay, checked against the configuration catalog of its CAS version. Use before writing any cas.*, spring.* or management.* setting.
---

# CAS settings in this overlay

## Find the setting

1. Use the documentation of this overlay's CAS version, as `AGENTS.md` explains (`development` for CAS
   `8.1.0-RC4`).
2. Read the documentation page of the feature, as Markdown (`.md` instead of `.html`); the version's `llms.txt` lists the
   pages. The page says which module the feature needs and lists the settings it uses.
3. Confirm each setting in the configuration catalog of that version:

   ```bash
   curl -s https://apereo.github.io/cas/assets/data/development/index.json \
     | jq '(.docs // .)[] | select(.name | startswith("cas.authn.ldap")) | {name, type, defaultValue, module, deprecated, replacement}'
   ```

   Each entry names the setting, its type, its default value, its description and the module that reads it. Without
   network access, `./gradlew exportConfigMetadata` exports the settings of the CAS modules in this overlay instead.
4. A setting that is not in the catalog does not exist in this version: do not use it, and say so. A deprecated setting
   names its replacement; use the replacement.

## Write it

- Settings go in `etc/cas/config/cas.properties` (or the file the deployment already uses for them), one per line, in
  the form the documentation shows. Keep related settings together and keep existing comments.
- Make sure the module the feature needs is in the `dependencies` block of `build.gradle`; without it the setting is
  accepted but nothing uses it, and CAS gives no warning. Add the module without a version.
- Indexed settings, such as `cas.authn.ldap[0].ldap-url`, describe one item of a list: keep the same index for the
  settings of one item.
- Every setting can also be given as an environment variable or a system property; follow what the deployment already
  does.
- Secrets (bind passwords, client secrets, signing and encryption keys) stay out of files under source control. Reference
  them the way the deployment already does, such as an environment variable, and never repeat their values.
- Do not set a value that equals the default unless the person asks: defaults change with good reason between versions.

## Check it

Build and start CAS (`./gradlew clean build run`), then read the startup log for errors and warnings that name the
settings you changed. Once CAS is ready, it logs an error that lists the settings it does not recognize, such as
misspelled, renamed or removed ones, and ignores them. Explain to the person what each new setting does, from its
description in the catalog.
