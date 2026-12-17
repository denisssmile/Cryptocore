import contextlib, io, tempfile, unittest
from pathlib import Path
from src.main import derive_main

class TestDeriveCLI(unittest.TestCase):
    def test_known_vector(self):
        out=io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(derive_main(["--password","password","--salt","73616c74","--iterations","1","--length","20"]),0)
        self.assertTrue(out.getvalue().startswith("120fb6cffcf8b32c43e7225256c4f837a86548c9 73616c74"))
    def test_raw_output(self):
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/"key.bin"
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(derive_main(["--password","p","--salt","0102","--iterations","2","--length","16","--output",str(path)]),0)
            self.assertEqual(len(path.read_bytes()),16)

if __name__ == "__main__": unittest.main()
