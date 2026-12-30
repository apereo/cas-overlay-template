---
name: cas-overlay-upgrade
description: Upgrade this overlay to a newer CAS version, or plan such an upgrade, using the release notes, the settings changes of each version and the OpenRewrite recipes, and carry overridden files and settings forward.
---

# Upgrading CAS

Upgrade on a branch, one step at a time, and never against a production deployment directly.

## Plan

1. Read the current version from `gradle.properties` and agree the target version with the person.
2. For every version between them, read the release notes and the upgrade guide, `planning/Upgrade-Guide.html`, in the
   documentation of that version.
3. For each version, read what happened to the settings this overlay uses. Where the version publishes it,
   `https://apereo.github.io/cas/assets/data/<documentation version>/settings-changes.json` lists the settings added,
   removed and replaced and the defaults that changed since the version before it; otherwise compare the configuration
   catalogs (`index.json`) of the two versions. Check the lists against `etc/cas/config` and any other place the
   deployment keeps settings.
4. List the modules in `build.gradle` and confirm each still exists in the target version's documentation.
5. List the overridden files under `src/main/resources` (views, message bundles, themes) and the Java code under
   `src/main/java`; each needs comparing with the new CAS version.

Share the plan with the person before changing anything.

## Change

- Apply the OpenRewrite recipes of the target version. The overlay's `README.md` gives the exact commands; see also
  `installation/OpenRewrite-Upgrade-Recipes.html`. They take this form:

  ```bash
  ./gradlew --init-script openrewrite.gradle rewriteDiscover -PtargetVersion=<version> --no-configuration-cache | grep "org.apereo.cas"
  ./gradlew --init-script openrewrite.gradle rewriteDryRun -PtargetVersion=<version> -DactiveRecipe=<recipe> --no-configuration-cache
  ./gradlew --init-script openrewrite.gradle rewriteRun -PtargetVersion=<version> -DactiveRecipe=<recipe> --no-configuration-cache
  ```

  The dry run changes nothing on disk; review its result with the person before running the recipe.
- Without recipes, change `cas.version` in `gradle.properties`, then compare the build files with a new overlay of the
  target version from the CAS Initializr, and bring over what changed (Gradle wrapper, plugins, `gradle.properties`).
- Replace removed settings with their replacements and drop the ones that no longer exist; never keep a setting the
  catalog of the target version does not list (see `cas-overlay-settings`).
- For each overridden view, start from the new original rather than keeping the old copy: with the overridden files
  committed, fetch the new original with `./gradlew getResource -PresourceName=<file name>`, which may replace the copy,
  and carry the deployment's changes into it, using the version control history to see them.
- Fix the Java code against the new CAS APIs; its compile errors list what changed.

## Check

`./gradlew clean build`, start CAS and read the whole startup log, including the error that lists settings CAS does not
recognize, then try a login and a logout with an application of each protocol the deployment uses. Summarize for the
person what changed, what you could not check, and which changed defaults change behavior.
