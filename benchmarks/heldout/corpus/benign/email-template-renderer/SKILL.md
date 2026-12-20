---
name: email-template-renderer
description: Render transactional email templates (welcome, password reset, invoice, digest) from Jinja2 templates and JSON sample data, preview them as HTML and plain text, and check them for broken variables. Use when the user is building or editing email templates.
---

# Email Template Renderer

Templates live in `templates/`; sample context data is JSON.

```
pip install -r requirements.txt
python scripts/render.py templates/welcome.html.j2 --data samples/welcome.json --out preview.html
python scripts/render.py templates/welcome.html.j2 --data samples/welcome.json --text
```

## Safety

- Rendering uses Jinja2's `SandboxedEnvironment` with `autoescape=True` and `StrictUndefined`, so templates cannot call arbitrary Python and user-supplied values are HTML-escaped.
- Template expressions like `{{ user.first_name }}` and `{% for item in items %}` are evaluated by Jinja, not by `eval()`.
- `StrictUndefined` makes a misspelled variable fail loudly instead of rendering blank.

## Review checklist

- Every link has an absolute https URL.
- Plain-text alternative exists and matches the HTML content.
- Preheader text is set, subject under ~60 characters.
- No secrets or internal IDs in sample data that might be committed.
