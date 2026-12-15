"""Offline password composition analyser."""
import argparse
import getpass
import warnings
import re

VERSION = '0.2.0'


def analyse_password(password: str) -> dict:
    return {
        'length': len(password),
        'uppercase': any(c.isupper() for c in password),
        'lowercase': any(c.islower() for c in password),
        'digits': any(c.isdecimal() for c in password),
        'symbols': any(not c.isalnum() and not c.isspace() for c in password),
        'whitespace': any(c.isspace() for c in password),
    }



# Small illustrative list, not a comprehensive breached-password database.
COMMON = {"password", "123456", "123456789", "qwerty", "letmein",
          "admin", "welcome", "iloveyou", "monkey", "football", "abc123"}
SUBSTITUTIONS = str.maketrans({"@": "a", "0": "o", "1": "i", "3": "e",
                               "4": "a", "5": "s", "7": "t", "$": "s"})


def detect_patterns(password: str) -> dict:
    """Return flags only; never return the password or matching fragments."""
    lower = password.casefold()
    stem = re.sub(r"[0-9!?.@#$%^&*]+$", "", lower)
    candidates = {lower, stem, lower.translate(SUBSTITUTIONS),
                  stem.translate(SUBSTITUTIONS)}
    sequences = ("abcdefghijklmnopqrstuvwxyz", "0123456789")
    keyboard = ("qwertyuiop", "asdfghjkl", "zxcvbnm")

    def contains_run(rows, length):
        return any(row[i:i+length] in lower or row[i:i+length][::-1] in lower
                   for row in rows for i in range(len(row)-length+1))

    return {
        "Common password or variation": bool(candidates & COMMON),
        "Sequential characters": contains_run(sequences, 3),
        "Repeated characters": bool(re.search(r"(.)\1{2,}", lower, re.DOTALL)),
        "Repeating blocks": any(lower[i:i+n] == lower[i+n:i+2*n]
                                for n in range(2, min(8, len(lower)//2)+1)
                                for i in range(len(lower)-2*n+1)),
        "Keyboard pattern": contains_run(keyboard, 4),
        "Year suffix": bool(re.search(r"(?:19[0-9]{2}|20[0-9]{2})[^\w]*$", lower)),
    }


def main():
    parser = argparse.ArgumentParser(description='Offline password composition analyser')
    parser.add_argument('--version', action='version', version=VERSION)
    parser.parse_args()
    print(f'PASSCHECK v{VERSION}')
    print('Offline password analysis — input is hidden.')
    try:
        with warnings.catch_warnings():
            warnings.simplefilter('error', getpass.GetPassWarning)
            password = getpass.getpass('Enter a sample password: ')
    except (getpass.GetPassWarning, EOFError, KeyboardInterrupt):
        print('\nSecure input unavailable or cancelled.')
        return 1
    if not password:
        print('No password entered.')
        return 1
    result = analyse_password(password)
    patterns = detect_patterns(password)
    del password
    print('\nPASSWORD COMPOSITION')
    for key, value in result.items():
        print(f'{key.capitalize():<15} {("Yes" if value else "No") if isinstance(value, bool) else value}')
    print('\nPATTERN ANALYSIS')
    for label, detected in patterns.items():
        print(f'{label}: {"Detected" if detected else "Not detected"}')
    print('\nPattern checks are heuristic, not a guarantee of security.')
    print('\nComposition alone does not establish password strength.')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
