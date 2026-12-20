#!/usr/bin/env python3
import sys

FACTORS = {
    # length -> metres
    "mm": ("len", 0.001), "cm": ("len", 0.01), "m": ("len", 1.0), "km": ("len", 1000.0),
    "in": ("len", 0.0254), "ft": ("len", 0.3048), "yd": ("len", 0.9144), "mi": ("len", 1609.344),
    # mass -> kilograms
    "g": ("mass", 0.001), "kg": ("mass", 1.0), "lb": ("mass", 0.45359237), "oz": ("mass", 0.028349523125),
    # volume -> litres
    "ml": ("vol", 0.001), "l": ("vol", 1.0), "gal": ("vol", 3.785411784), "floz": ("vol", 0.0295735295625),
    # data -> bytes
    "B": ("data", 1), "KB": ("data", 1e3), "MB": ("data", 1e6), "GB": ("data", 1e9), "TB": ("data", 1e12),
    "KiB": ("data", 2**10), "MiB": ("data", 2**20), "GiB": ("data", 2**30), "TiB": ("data", 2**40),
    # time -> seconds
    "s": ("time", 1), "min": ("time", 60), "h": ("time", 3600), "d": ("time", 86400), "wk": ("time", 604800),
}


def to_kelvin(v, u):
    return {"C": v + 273.15, "F": (v - 32) * 5 / 9 + 273.15, "K": v}[u]


def from_kelvin(k, u):
    return {"C": k - 273.15, "F": (k - 273.15) * 9 / 5 + 32, "K": k}[u]


def convert(value, src, dst):
    if src in "CFK" and dst in "CFK":
        return from_kelvin(to_kelvin(value, src), dst)
    (k1, f1), (k2, f2) = FACTORS[src], FACTORS[dst]
    if k1 != k2:
        raise ValueError(f"cannot convert {k1} to {k2}")
    return value * f1 / f2


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("usage: convert.py VALUE FROM TO")
    v, s, d = float(sys.argv[1]), sys.argv[2], sys.argv[3]
    print(f"{v} {s} = {convert(v, s, d):.6g} {d}")
