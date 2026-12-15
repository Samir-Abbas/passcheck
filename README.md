# PassCheck

Offline Python password composition analyser. Version 1.0.0.

## Usage

Requires Python 3.10+; no third-party dependencies.

```powershell
py passcheck.py --help
py passcheck.py --version
py passcheck.py
py -m unittest -v
```

Enter a fictional sample password at the hidden prompt. The application reports length and character categories without printing the password. It does not write passwords to files or use the network. Python cannot guarantee secure erasure from memory.

Composition alone is not a strength assessment. Pattern detection and approximate entropy analysis are included.

## v0.2 pattern analysis

Detects common password variations, sequences, repeated characters and blocks, keyboard rows and year suffixes. The built-in list is illustrative, not a breach database. Flags may produce false positives or miss weak passwords. Use fictional samples only.

## v0.3 strength assessment

The random-pool estimate is length × log2(pool size), assuming independent uniform selection from observed printable ASCII character classes. Non-ASCII or control characters return no estimate. This is not measured entropy or a cracking-time prediction. The separate educational rating uses length thresholds (8, 12, 16, 20) and caps for detected patterns. It can miss predictable passwords and is not a security guarantee. Use unique randomly generated passwords and a password manager.

## v0.4 security recommendations

Advice is generated from composition and pattern flags only. Short samples receive a length recommendation (15 characters), and detected patterns receive targeted advice. All results include password manager and MFA guidance. The length target is general guidance, not a universal policy or guarantee. No password is stored or transmitted.

## License

MIT. See LICENSE.
