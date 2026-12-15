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


if __name__ == '__main__':
    unittest.main()
