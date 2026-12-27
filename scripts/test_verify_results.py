"""Negative checks for missing and substituted results."""
import contextlib
import io
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from tempfile import TemporaryDirectory

from verify_results import backend, browser, BROWSER, REQUIRED


class GateTest(unittest.TestCase):
    def test_surefire(self):
        with TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            result = Path(tmp, 'TEST-fixture.xml')
            root = ET.Element('testsuite', skipped='0', failures='0', errors='0')
            for group in REQUIRED.values():
                for suite, names in group.items():
                    for name in names:
                        ET.SubElement(root, 'testcase', classname='dev.vocschool.' + suite, name=name)
            root.set('tests', str(len(root)))
            tree = ET.ElementTree(root)
            tree.write(result)
            backend(Path(tmp))
            for item in root:
                original = item.attrib['name']
                item.set('name', 'unrelated')
                tree.write(result)
                with self.assertRaises(ValueError):
                    backend(Path(tmp))
                item.set('name', original)
            for event in ('skipped', 'error', 'failure'):
                child = ET.SubElement(root[-1], event)
                tree.write(result)
                with self.assertRaises(ValueError):
                    backend(Path(tmp))
                root[-1].remove(child)
            root.append(root[0])
            root.set('tests', str(len(root)))
            tree.write(result)
            with self.assertRaises(ValueError):
                backend(Path(tmp))

    def test_browser(self):
        specs = [dict(file=f, title=t, tests=[dict(expectedStatus='passed', results=[dict(status='passed')])])
                 for f, t in BROWSER]
        report = dict(suites=[dict(specs=specs)], errors=[])
        browser(report)
        for spec in specs:
            title = spec['title']
            spec['title'] = 'unrelated'
            with self.assertRaises(ValueError):
                browser(report)
            spec['title'] = title
            for status in ('failed', 'skipped', 'timedOut', 'interrupted'):
                spec['tests'][0]['results'][0]['status'] = status
                with self.assertRaises(ValueError):
                    browser(report)
            spec['tests'][0]['results'][0]['status'] = 'passed'
        specs[0]['tests'][0]['results'].insert(0, dict(status='failed'))
        with self.assertRaises(ValueError):
            browser(report)


if __name__ == '__main__':
    unittest.main()
