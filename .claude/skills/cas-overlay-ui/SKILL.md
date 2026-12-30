---
name: cas-overlay-ui
description: Change the look, text or pages of the CAS user interface in this overlay (themes, CSS and scripts, messages and languages, overridden views) with the fewest overridden files.
---

# User interface

Read the user interface pages of this CAS version first (see `AGENTS.md`):
`ux/User-Interface-Customization.html` and the pages it links for views, themes, CSS and localization.
Each page also has a Markdown copy, at the same address ending in `.md`.

## Pick the smallest change

Prefer the first of these that does the job; overridden views cost the most at every upgrade.

1. **Theme properties and CSS.** What the pages show, such as the logo, the footer, the language selector or parts of
   the login form, is set by theme properties: deployment-wide changes go in `src/main/resources/cas-theme-custom.properties`,
   with only the properties that differ from `cas-theme-default.properties` of the CAS web application. Colors, fonts
   and other styles go in `src/main/resources/static/css/custom.css`, which CAS always loads; overriding the
   `--cas-theme-*` variables recolors every page.
   The theme builder in the CAS header previews these changes live and exports both files, so a person may prefer it to
   editing them blind.
   Some behavior is set by CAS settings instead (see `cas-overlay-settings`).
2. **A named theme.** When only some applications get another look: a `<theme>.properties` file at the root of
   `src/main/resources`, holding only the properties it changes, with its CSS and scripts under
   `src/main/resources/static/themes/<theme>/`, applied to the applications whose service definitions name it (see
   `cas-overlay-services`).
3. **Messages.** Change or add text in `src/main/resources/custom_messages.properties`, and in
   `custom_messages_<language>.properties` for other languages, using the keys of the CAS message bundles
   (`messages.properties` of the CAS web application). CAS also reads them from `/etc/cas/config`, so follow where the
   deployment keeps them. Do not copy whole message bundles.
4. **Overridden views.** Only when the page structure itself must change: copy the one template from the CAS web
   application and change the copy. Its path under `src/main/resources/templates` must match the original exactly, or
   CAS keeps using its own.

   ```bash
   ./gradlew listTemplateViews
   ./gradlew getResource -PresourceName=<file name>
   ```

   Change as little of the copy as possible, keep its fragments and expressions, and tell the person which files are now
   overridden, since each must be compared with the new CAS version on every upgrade (see `cas-overlay-upgrade`).

## Check it

Build and run CAS, then open the pages you changed: `/cas/login`, `/cas/logout`, and with a theme,
`/cas/login?theme=<theme>`. Check the browser console for missing CSS or scripts and the CAS log for template errors.
Check the pages on a small screen too.
