import unittest
from bound.shen_context import session,message
class Context(unittest.TestCase):
    def test_all_fields(self):
        n=2**2047+123
        pubs={str(i):bytes([i])*96 for i in range(1,6)}
        s=session(n,pubs);h=b'h'*48;mh='00'*32
        a=message(h,s,1,mh,'1',0)
        self.assertEqual(s,session(n,dict(reversed(list(pubs.items())))))
        self.assertNotEqual(s,session(n+2,pubs))
        self.assertNotEqual(s,session(n,{**pubs,'1':b'z'*96}))
        for args in [(b'y'*48,s,1,mh,'1',0),(h,b'x'*32,1,mh,'1',0),(h,s,2,mh,'1',0),(h,s,1,'01'*32,'1',0),(h,s,1,mh,'2',0),(h,s,1,mh,'1',1)]:
            self.assertNotEqual(a,message(*args))
        for args in [(b'',s,1,mh,'1',0),(h,s,0,mh,'1',0),(h,s,1,'f','1',0),(h,s,1,mh,'0',0),(h,s,1,mh,'1',-1)]:
            with self.assertRaises(ValueError):message(*args)
if __name__=='__main__':unittest.main()
