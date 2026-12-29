"""Pure roster/normalization/threshold policy tests (not crypto or HTTP)."""
import unittest,itertools
from active_policy import *
class PolicyTests(unittest.TestCase):
    def test_all_subsets(self):
        ids=list(range(1,6));weights=dict(zip(ids,[7000,9000,11000,15000,18000]))
        checks=0
        for r in ids:
            for u in itertools.combinations(ids,r):
                z=[int(i in u) for i in ids]
                packet=dict(r=1,Z=z,n=sum(weights[i] for i in u),proofs=[{} for i in u])
                for i in u:
                    self.assertEqual(validate_packet(ids,weights,i,1,packet),list(u));checks+=1
                for j in set(ids)-set(u):
                    with self.assertRaises(ValueError):validate_packet(ids,weights,j,1,packet)
                for k in range(1,len(u)+1):
                    for d in itertools.combinations(u,k):
                        for i in d:
                            if len(d)<3:
                                with self.assertRaisesRegex(ValueError,'below threshold'):recovery_ids(list(d),i,dict.fromkeys(d),3)
                            else:
                                a=recovery_ids(list(d),i,dict.fromkeys(d),3)
                                self.assertEqual(len(set(a)),3)
                                self.assertIn(i,a);self.assertTrue(set(a)<=set(d))
        self.assertEqual(checks,80)
    def test_invalid_packets(self):
        ids=list(range(1,6));w=dict.fromkeys(ids,12000)
        b=dict(r=1,Z=[1,0,1,0,1],n=36000,proofs=[{}, {}, {}])
        for change in ({'r':True},{'r':0},{'Z':[1,1,0,0,0]},{'Z':[1,0,1,0,True]},
                       {'Z':[0]*5},{'Z':[1]*4},{'n':48000},{'n':36000.0},{'proofs':[{}]*2}):
            with self.assertRaises(ValueError):validate_packet(ids,w,1,1,dict(b,**change))
        for bad in ([],[1,1],[2,1],[6],[True]):
            with self.assertRaises(ValueError):roster(ids,bad)
        with self.assertRaisesRegex(ValueError,'bad share context'):recovery_ids(ids,1,{2:None,3:None,4:None},3)
if __name__=='__main__':unittest.main(verbosity=2)
