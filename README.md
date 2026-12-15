# PassCheck

Offline Python password composition analyser. Version 0.1.0.

## Usage

Requires Python 3.10+; no third-party dependencies.

```powershell
py passcheck.py
py -m unittest -v
```

Enter a fictional sample password at the hidden prompt. The application reports length and character categories without printing the password. It does not write passwords to files or use the network. Python cannot guarantee secure erasure from memory.

Composition alone is not a strength assessment. Pattern detection and approximate entropy analysis are planned for later milestones.
