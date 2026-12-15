"""Offline password strength analyser."""
import argparse
import getpass
import warnings
import re
import math

VERSION = '1.0.0'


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


def estimate_entropy(password: str):
    """Uniform random ASCII pool model; not actual password entropy."""
    if any(ord(c) < 32 or ord(c) > 126 for c in password):
        return None
    pool = sum(size for chars, size in (
        ("abcdefghijklmnopqrstuvwxyz", 26),
        ("ABCDEFGHIJKLMNOPQRSTUVWXYZ", 26),
        ("0123456789", 10),
        (" !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~", 33),
    ) if any(c in chars for c in password))
    return len(password) * math.log2(pool) if pool else 0.0


def assess_strength(password: str) -> dict:
    """Educational length-based heuristic with conservative pattern caps."""
    length = len(password)
    patterns = detect_patterns(password)
    score = sum(length >= threshold for threshold in (8, 12, 16, 20))
    if patterns["Common password or variation"]:
        score = 0
    elif any(patterns.values()):
        score = min(score, 2)
        if length < 12:
            score = min(score, 1)
    return {"entropy_bits": estimate_entropy(password), "score": score,
            "rating": ("Very Weak", "Weak", "Moderate", "Strong", "Very Strong")[score]}


def recommend_security(composition: dict, patterns: dict) -> list[str]:
    """Generate advice from flags only, without accessing the password."""
    advice = []
    if composition['length'] < 15:
        advice.append('Choose a longer password; aim for at least 15 characters.')
    messages = {
        'Common password or variation': 'Replace common passwords and predictable substitutions entirely.',
        'Sequential characters': 'Avoid alphabetical and numerical sequences.',
        'Repeated characters': 'Avoid repeated characters as a way to increase length.',
        'Repeating blocks': 'Avoid repeating the same block of characters.',
        'Keyboard pattern': 'Avoid predictable keyboard patterns.',
        'Year suffix': 'Avoid predictable years and dates.',
    }
    for flag, message in messages.items():
        if patterns.get(flag):
            advice.append(message)
    if not advice:
        advice.append('No specific weaknesses detected by these checks; this does not guarantee security.')
    advice.extend([
        'Use a password manager to generate and store unique random passwords for each account.',
        'Enable multi-factor authentication where available; prefer passkeys or security keys when supported.',
    ])
    return advice


def main():
    parser = argparse.ArgumentParser(description='Offline password strength analyser', epilog='Use fictional samples only. No breach lookup or security guarantee.')
    parser.add_argument('--version', action='version', version=VERSION)
    parser.parse_args()
    print(f'PASSCHECK v{VERSION}')
    print('Offline password analysis — input is hidden.')
    print('Use fictional samples only.')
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
    strength = assess_strength(password)
    advice = recommend_security(result, patterns)
    del password
    print('\n' + '=' * 48)
    print('PASSWORD COMPOSITION')
    for key, value in result.items():
        print(f'{key.capitalize():<15} {("Yes" if value else "No") if isinstance(value, bool) else value}')
    print('\nPATTERN ANALYSIS')
    for label, detected in patterns.items():
        print(f'{label}: {"Detected" if detected else "Not detected"}')
    print('\nPattern checks are heuristic, not a guarantee of security.')
    print('\nSTRENGTH ASSESSMENT')
    bits = strength['entropy_bits']
    print('Random-pool entropy: ' + (f'{bits:.1f} bits' if bits is not None else 'Unavailable for non-printable or non-ASCII input'))
    print(f"Heuristic rating: {strength['rating']}")
    print('Strength: [' + '#' * (strength['score'] + 1) + '-' * (4 - strength['score']) + ']')
    print('Random-pool entropy assumes uniform independent character selection.')
    print('Rating is educational, not proof of security or breach status.')
    print('\nSECURITY RECOMMENDATIONS')
    for item in advice:
        print(f'- {item}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
