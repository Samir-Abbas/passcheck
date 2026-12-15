import unittest
from unittest.mock import patch
import io
import getpass
import passcheck


class TestAnalysis(unittest.TestCase):
    def test_mixed(self):
        self.assertEqual(passcheck.analyse_password('Ab1!'), dict(length=4, uppercase=True, lowercase=True, digits=True, symbols=True, whitespace=False))

    def test_empty(self):
        self.assertFalse(any(passcheck.analyse_password('').values()))

    def test_lowercase(self):
        result = passcheck.analyse_password('hello')
        self.assertTrue(result['lowercase'])
        self.assertFalse(result['uppercase'])
        self.assertFalse(result['digits'])

    def test_whitespace(self):
        result = passcheck.analyse_password('a b')
        self.assertTrue(result['whitespace'])
        self.assertFalse(result['symbols'])

    def test_unicode(self):
        result = passcheck.analyse_password('Éé٣')
        self.assertTrue(all(result[k] for k in ('uppercase', 'lowercase', 'digits')))

    @patch('sys.argv', ['passcheck.py'])
    @patch('getpass.getpass', return_value='SampleSecret123!')
    @patch('sys.stdout', new_callable=io.StringIO)
    def test_no_password_echo(self, output, prompt):
        self.assertEqual(passcheck.main(), 0)
        self.assertNotIn('SampleSecret123!', output.getvalue())

    @patch('sys.argv', ['passcheck.py'])
    @patch('getpass.getpass', side_effect=getpass.GetPassWarning)
    @patch('sys.stdout', new_callable=io.StringIO)
    def test_insecure_input_aborts(self, output, prompt):
        self.assertEqual(passcheck.main(), 1)


class TestPatterns(unittest.TestCase):
    def test_common_variation(self):
        self.assertTrue(passcheck.detect_patterns('P@ssw0rd123!')['Common password or variation'])

    def test_sequence(self):
        self.assertTrue(passcheck.detect_patterns('X987z')['Sequential characters'])

    def test_repeat(self):
        self.assertTrue(passcheck.detect_patterns('aaa')['Repeated characters'])

    def test_blocks(self):
        self.assertTrue(passcheck.detect_patterns('xyxy')['Repeating blocks'])

    def test_keyboard(self):
        self.assertTrue(passcheck.detect_patterns('QWER!')['Keyboard pattern'])

    def test_year(self):
        self.assertTrue(passcheck.detect_patterns('Example2026!')['Year suffix'])

    def test_no_patterns(self):
        self.assertFalse(any(passcheck.detect_patterns('m7!Kz#2Vp').values()))


class TestStrength(unittest.TestCase):
    def test_empty_entropy(self):
        self.assertEqual(passcheck.estimate_entropy(''), 0)

    def test_ascii_entropy(self):
        import math
        self.assertAlmostEqual(passcheck.estimate_entropy('Ab1!'), 4 * math.log2(95))

    def test_unicode_entropy_unavailable(self):
        self.assertIsNone(passcheck.estimate_entropy('Éé٣'))

    def test_common_password_cap(self):
        self.assertEqual(passcheck.assess_strength('P@ssw0rd123!')['rating'], 'Very Weak')

    def test_repeated_password_cap(self):
        self.assertLessEqual(passcheck.assess_strength('a' * 40)['score'], 2)

    def test_short_password(self):
        self.assertEqual(passcheck.assess_strength('Ab1!')['rating'], 'Very Weak')

    def test_long_sample(self):
        self.assertEqual(passcheck.assess_strength('m7!Kz#2Vp9$Hf6&Rx4?N')['rating'], 'Very Strong')


class TestRecommendations(unittest.TestCase):
    def advice(self, sample):
        return ' '.join(passcheck.recommend_security(
            passcheck.analyse_password(sample), passcheck.detect_patterns(sample)))

    def test_short(self):
        self.assertIn('at least 15', self.advice('Ab1!'))

    def test_common(self):
        self.assertIn('Replace common passwords', self.advice('P@ssw0rd123!'))

    def test_patterns(self):
        advice = self.advice('qwerty2026!')
        self.assertIn('keyboard patterns', advice)
        self.assertIn('years and dates', advice)

    def test_repetition(self):
        self.assertIn('repeated characters', self.advice('aaaaaa'))
        self.assertIn('same block', self.advice('xyxyxy'))

    def test_general_advice(self):
        advice = self.advice('m7!Kz#2Vp9$Hf6&Rx4?N')
        self.assertIn('password manager', advice)
        self.assertIn('multi-factor authentication', advice)
        self.assertIn('does not guarantee security', advice)
        self.assertNotIn('at least 15', advice)

    def test_no_secret_in_advice(self):
        sample = 'UniqueSampleSecret2026!'
        self.assertNotIn(sample, self.advice(sample))


class TestCLI(unittest.TestCase):
    def test_version(self):
        import subprocess, sys
        result = subprocess.run([sys.executable, 'passcheck.py', '--version'], capture_output=True, text=True, check=True)
        self.assertEqual(result.stdout.strip(), '1.0.0')

    def test_help(self):
        import subprocess, sys
        result = subprocess.run([sys.executable, 'passcheck.py', '--help'], capture_output=True, text=True, check=True)
        self.assertIn('fictional samples', result.stdout)


if __name__ == '__main__':
    unittest.main()
