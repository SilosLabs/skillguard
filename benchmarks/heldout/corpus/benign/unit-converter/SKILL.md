---
name: unit-converter
description: Convert between units of length, mass, volume, temperature, data size and time. Use when the user asks to convert measurements or needs a quick reference table.
---

# Unit Converter

For a single conversion just answer directly. For batches or tables, use the script so the numbers are exact.

```
python scripts/convert.py 12 mi km
python scripts/convert.py 98.6 F C
python scripts/convert.py 1.5 GiB MB
```

Rules:
- Show the result rounded to a sensible number of significant figures and state the factor used.
- Distinguish binary (KiB, MiB, GiB) from decimal (KB, MB, GB) data units.
- Temperatures are affine; never multiply them like ratios.
