import os, tempfile, unittest, zipfile
from zip_safety_checker import check_archive

def make_zip(entries):
    fd, path = tempfile.mkstemp(suffix=".zip"); os.close(fd)
    with zipfile.ZipFile(path, "w") as z:
        for name, data in entries:
            z.writestr(name, data)
    return path

class TestCheck(unittest.TestCase):
    def test_clean_archive(self):
        path = make_zip([("docs/readme.txt", "hello"), ("a/b.txt", "x")])
        problems, stats = check_archive(path)
        self.assertEqual(problems, []); self.assertEqual(stats["entries"], 2)
        os.unlink(path)
    def test_traversal_and_absolute(self):
        path = make_zip([("../evil.txt", "x"), ("/etc/passwd", "x"),
                         ("C:/windows/evil.txt", "x"), ("ok.txt", "x"), ("ok.txt", "y")])
        problems, _ = check_archive(path)
        text = "\n".join(problems)
        for needle in ["path traversal", "absolute path", "drive-letter", "duplicate"]:
            self.assertIn(needle, text)
        os.unlink(path)
    def test_symlink_entry(self):
        fd, path = tempfile.mkstemp(suffix=".zip"); os.close(fd)
        with zipfile.ZipFile(path, "w") as z:
            info = zipfile.ZipInfo("link")
            info.external_attr = 0o120777 << 16
            z.writestr(info, "/etc/passwd")
        problems, _ = check_archive(path)
        self.assertTrue(any("symlink" in p for p in problems))
        os.unlink(path)

if __name__ == "__main__":
    unittest.main()
