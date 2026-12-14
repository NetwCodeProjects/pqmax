"""Transcribe NIST SP 800-185 KMAC_samples.pdf (pdftotext -layout output) into
a line-oriented vector file. Usage: kmac_samples_extract.py IN.txt OUT.txt"""
import re
import sys

text = open(sys.argv[1], encoding="utf-8", errors="replace").read()
text = text.replace("\r", "").replace("\f", "\n")
blocks = re.split(r"\n\s*Sample #(\d+)\s*\n", text)[1:]
out = [
    "# Transcribed by scripts/kmac_samples_extract.py from NIST KMAC_samples.pdf",
    "# (csrc.nist.gov, SP 800-185 examples). S \"(null)\" in the PDF = empty string.",
]


def hexlines(seg):
    return "".join(re.findall(r"\b[0-9A-F]{2}\b", seg))


for num, body in zip(blocks[0::2], blocks[1::2]):
    body = body.split("=====")[0]
    strength = re.search(r"Security Strength: (\d+)-bits", body).group(1)
    key = hexlines(re.search(r"Key is\s*\n(.*?)\n\s*Length of data", body, re.S).group(1))
    data = hexlines(re.search(r"Data is\s*\n(.*?)\n\s*Requested output", body, re.S).group(1))
    length = re.search(r"Requested output length is (\d+)-bits", body).group(1)
    s = re.search(r'S \(as a character string\) is\s*\n\s*"([^"]*)"', body).group(1)
    s = "" if s == "(null)" else s
    outval = hexlines(body.split("Outval is", 1)[1])
    out += ["", f"Sample = {num}", f"Strength = {strength}", f"Key = {key}",
            f"Data = {data}", f"L = {length}", f"S = {s}", f"Outval = {outval}"]
open(sys.argv[2], "w", encoding="ascii", newline="\n").write("\n".join(out) + "\n")
