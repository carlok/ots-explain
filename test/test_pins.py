"""Version pins that must move together. A Dependabot bump of one without the other passes every other test and then
breaks `./podman.sh test` (Chromium not found), so this fails the bump's own CI run instead."""
import json, os, re, unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Pins(unittest.TestCase):
    def test_playwright_package_matches_the_ci_image_tag(self):
        pkg = json.load(open(os.path.join(ROOT, "package.json")))
        want = pkg["devDependencies"]["playwright"]
        self.assertRegex(want, r"^\d+\.\d+\.\d+$", "pin Playwright exactly (no ^ or ~): the image ships one Chromium build")
        tag = re.search(r"^FROM mcr\.microsoft\.com/playwright:v(\S+?)-\w+ AS ci", open(os.path.join(ROOT, "Containerfile")).read(), re.M)
        self.assertIsNotNone(tag, "Containerfile has no playwright image for the ci target")
        self.assertEqual(tag.group(1), want, "Containerfile's playwright image tag and package.json's playwright version differ")


if __name__ == "__main__":
    unittest.main()
