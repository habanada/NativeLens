# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
import importlib.util, pathlib, unittest
spec=importlib.util.spec_from_file_location('compare',pathlib.Path(__file__).with_name('compare-runtime-reports.py'))
m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
class Tests(unittest.TestCase):
    def test_sites(self):
        a=lambda off: {'token':'0x06000001','offset':off}
        b=lambda off: {'token':'0x06000001','il':off}
        report={'valid':True,'runtimeCode':{'events':[a('IL_0000'),a('IL_0001')]},'runtimeCodeLegacy':{'evidence':[b('IL_0000'),b('IL_0002')]}}
        x=m.compare(report); self.assertEqual(x['sharedSiteCount'],1); self.assertEqual(len(x['primaryOnly']),1); self.assertEqual(len(x['legacyOnly']),1)
    def test_reject_incomplete(self):
        with self.assertRaises(ValueError): m.compare({'valid':True})
if __name__=='__main__': unittest.main()
