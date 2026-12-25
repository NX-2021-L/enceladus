"""ENC-TSK-U99: the sign-in check needs PyJWT and cryptography inside this function's own package (the shared layer has neither)."""
import unittest
from pathlib import Path


class SignInLibrariesArePackaged(unittest.TestCase):
    def test_requirements_name_them(self):
        lines = (Path(__file__).resolve().parent / "requirements.txt").read_text().splitlines()
        names = {line.split(">=")[0].strip().lower() for line in lines if line and not line.startswith("#")}
        self.assertLessEqual({"pyjwt", "cryptography"}, names)


if __name__ == "__main__":
    unittest.main()
