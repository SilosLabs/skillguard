---
name: a11y-checker
description: Check HTML templates and JSX for common accessibility problems such as missing alt text, unlabeled form fields, skipped heading levels and low-information link text. Use when the user asks for an accessibility review of front-end code.
---

# Accessibility Checker

A quick static pass; it does not replace testing with a screen reader or axe in a browser.

1. Run `node scripts/check.mjs src/**/*.html` (or point it at `.jsx`/`.tsx` files).
2. Review each finding and propose a fix in the code:
   - `<img>` without `alt` -> add descriptive alt, or `alt=""` if decorative.
   - `<input>` without associated `<label>` or `aria-label`.
   - Heading levels that jump (h2 -> h4).
   - Links whose text is "click here", "here", "read more".
   - `onClick` on a `<div>`/`<span>` without `role` and `tabIndex`.
3. Mention WCAG 2.2 success criteria where relevant (1.1.1, 1.3.1, 2.4.4, 4.1.2).
4. Recommend running `npx @axe-core/cli <url>` against the running app for dynamic issues.
