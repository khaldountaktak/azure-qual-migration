"""Offline acceptance tests. No Azure credentials or network needed."""
import contextlib
import copy
import io
import os
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace
import migrate as m


def uid(n):
    return str(m.uuid.UUID(int=n))


class Campaign(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = tmp.name
        self.parents = {m.SOURCE:uid(1), "ALZ-LandingZones":m.SOURCE,
                        "ITGP":"ALZ-LandingZones", "ALZ-LandingZones-ITGP-OCP":"ITGP",
                        "Policy-dev":"ALZ-LandingZones-ITGP-OCP","ALZ-Platform":m.SOURCE}
        self.labels = {g:g for g in self.parents}
        self.subs = {uid(4):"ALZ-LandingZones-ITGP-OCP",uid(5):"Policy-dev",uid(6):"ALZ-Platform"}
        self.writes, self.objects = [], {}
        self.tenant = uid(1)
        self.cond = "((@Request[role:RoleDefinitionId] ForAnyOfAnyValues:GuidEquals {"+uid(8)+"}))"
        self.add(m.RD,uid(8),dict(type="CustomRole",roleName="App",assignableScopes=[m.MG+m.SOURCE],
                                    permissions=[{"actions":["*/read"]}]))
        self.add(m.RA,uid(9),dict(roleDefinitionId=m.AUTH+m.RD+"/"+uid(8),principalId=uid(10),
                                   principalType="ServicePrincipal",condition=self.cond,conditionVersion="2.0"))
        self.add(m.PD,"log",dict(policyRule={"then":{"effect":"audit"}},policyType="Custom"))
        self.add(m.PS,"logs",dict(policyDefinitions=[dict(policyDefinitionId=m.MG+m.SOURCE+m.AUTH+m.PD+"/log")]))
        self.add(m.PA,"assign",dict(policyDefinitionId=m.MG+m.SOURCE+m.AUTH+m.PS+"/logs",
                  notScopes=[m.MG+"ALZ-Platform"],parameters={"x":{"value":True}}),
                 identity=dict(type="SystemAssigned",principalId=uid(10)),location="francecentral")
        self.add(m.PE,"ex",dict(policyAssignmentId=m.MG+m.SOURCE+m.AUTH+m.PA+"/assign",
                 exemptionCategory="Waiver"))
        for mock in (patch.dict(os.environ,AZURE_TENANT_ID=uid(1),AZURE_CLIENT_ID=uid(2),AZURE_SP_OBJECT_ID=uid(3)),
                     patch.object(m,"az",self.cli),patch.object(m.time,"sleep",lambda _:None),
                     contextlib.redirect_stdout(io.StringIO())):
            mock.__enter__()
            self.addCleanup(mock.__exit__,None,None,None)
        self.call("discover")
        cfg = m.load("mapping.json")
        self.assertTrue(all(v["environment"]=="HOLD" for v in cfg["subscriptions"].values()))
        cfg["subscriptions"][uid(4)]["environment"]="NON-PROD"
        cfg["subscriptions"][uid(5)]["environment"]="PROD"
        cfg["subscriptions"][uid(6)]["environment"]="DIRECT"
        m.save("mapping.json",cfg)
        self.call("plan")
        self.token = m.digest(m.load("plan.json"))
        self.assertFalse(self.writes)

    def call(self,action,**kw):
        opts = dict(action=action,state=self.folder,apply=getattr(self,"token",None),
                    subscription=uid(4),environment="NON-PROD",governance_reviewed=True,external_reviewed=True)
        m.run(SimpleNamespace(**{**opts,**kw}))

    def add(self,kind,name,properties,group=m.SOURCE,**extras):
        path = m.MG+group+m.AUTH+kind+"/"+name
        self.objects[path] = dict(id=path,name=name,properties=properties,**extras)

    def children(self,g):
        return [dict(id=m.MG+n,name=n,displayName=self.labels[n],children=self.children(n))
                for n,p in self.parents.items() if p==g]+[
                dict(id="/subscriptions/"+n,name=n,displayName="test") for n,p in self.subs.items() if p==g]

    def cli(self,*args,missing=False):
        if args[:2]==("account","show"):
            return dict(environmentName="AzureCloud",tenantId=self.tenant,user=dict(name=uid(2),type="servicePrincipal"))
        if args[0]=="account":
            self.assertEqual(args[:5],("account","management-group","subscription","add","--name"))
            self.subs[args[-1]]=args[5]
            self.writes.append(args)
            return {}
        self.assertEqual(args[0],"rest")
        path=m.urlsplit(args[4]).path
        if args[2]=="put":
            self.writes.append(path)
            body=m.json.loads(m.Path(args[-1][1:]).read_text())
            n=path.split("/")[-1]
            if m.AUTH in path:
                if body.get("identity",{}).get("type")=="SystemAssigned":
                    body["identity"]["principalId"]=uid(11)
                self.objects[path]=dict(id=path,name=n,**body)
            else:
                self.parents[n]=body["properties"]["details"]["parent"]["id"].split("/")[-1]
                self.labels[n]=body["properties"]["displayName"]
            return {}
        if m.AUTH in path:
            items=[v for k,v in self.objects.items() if k.startswith(path+"/")]
            return dict(value=copy.deepcopy(items))
        name=path.split("/")[-1]
        if name not in self.parents:
            self.assertTrue(missing)
            return None
        return dict(name=name,properties=dict(tenantId=uid(1),displayName=self.labels[name],
                details=dict(parent=dict(id=m.MG+self.parents[name])),children=self.children(name)))

    def test_preflight(self):
        self.call("preflight")
        self.assertFalse(self.writes)

    def test_partial_stage(self):
        original = m.rest
        def fail(path,*args,**kw):
            if "/policyAssignments/" in path and kw.get("body"):
                raise RuntimeError("interruption")
            return original(path,*args,**kw)
        with patch.object(m,"rest",fail), self.assertRaisesRegex(RuntimeError,"interruption"):
            self.call("stage")
        self.assertIn(m.SOURCE+"-V2",self.parents)
        self.call("stage")
        self.call("verify")

    def test_hold(self):
        cfg=m.load("mapping.json")
        cfg["subscriptions"][uid(4)]["environment"]="HOLD"
        m.save("mapping.json",cfg)
        self.call("plan")
        self.token=m.digest(m.load("plan.json"))
        with self.assertRaisesRegex(ValueError,"HOLD"):
            self.call("move")
        self.assertFalse(self.writes)

    def test_edit_direct_plan(self):
        plan = m.load("plan.json")
        group = plan["directGroups"]["ALZ-Platform"]
        group.update(id="platform-new",display="Shared Platform")
        group["subscriptions"][uid(6)]["environment"] = "PROD"
        m.save("plan.json",plan)
        self.call("plan",from_plan=True)
        plan = m.load("plan.json")
        self.assertEqual(plan["targets"]["platform-new"]["display"],"Shared Platform")
        self.assertEqual(plan["targets"]["platform-new"]["parent"],m.SOURCE+"-V2")
        self.assertEqual(plan["targets"]["platform-new-PROD"]["parent"],"platform-new")
        self.assertEqual(plan["subscriptions"][uid(6)]["target"],"platform-new-PROD")
        self.token = m.digest(plan)
        self.call("stage")
        self.call("verify")
        self.call("move",subscription=uid(6),environment="PROD")
        self.assertEqual(self.subs[uid(6)],"platform-new-PROD")

    def test_reject_direct_reparent(self):
        original = m.load("mapping.json")
        plan = m.load("plan.json")
        groups = plan["directGroups"]
        groups[m.SOURCE]["subscriptions"][uid(6)] = groups["ALZ-Platform"]["subscriptions"].pop(uid(6))
        m.save("plan.json",plan)
        with self.assertRaisesRegex(ValueError,"parent changed"):
            self.call("plan",from_plan=True)
        self.assertEqual(m.load("mapping.json"),original)

    def test_roundtrip(self):
        self.call("stage")
        count=len(self.writes)
        self.call("stage")
        self.assertEqual(count,len(self.writes))
        self.call("verify")
        self.call("status")
        self.assertEqual(m.load("identities.json"),{uid(10):uid(11)})
        target=m.MG+m.SOURCE+"-V2"+m.AUTH
        ra=next(v["properties"] for k,v in self.objects.items() if k.startswith(target+m.RA))
        self.assertEqual(ra["principalId"],uid(11))
        self.assertEqual(ra["condition"],self.cond.replace(uid(8),m.load("plan.json")["customRoles"][uid(8)]))
        self.assertEqual(self.objects[target+m.PA+"/assign"]["properties"]["notScopes"],[m.MG+"ALZ-Platform-V2"])
        self.assertEqual(self.objects[target+m.PE+"/ex"]["properties"]["policyAssignmentId"],target+m.PA+"/assign")
        self.call("move")
        self.call("move")
        self.assertTrue(self.subs[uid(4)].endswith("-NON-PROD"))
        self.call("rollback")
        self.assertEqual(self.subs[uid(4)],"ALZ-LandingZones-ITGP-OCP")
        self.call("move",subscription=uid(5),environment="PROD")
        self.call("move",subscription=uid(6),environment="DIRECT")
        self.assertEqual(self.subs[uid(6)],"ALZ-Platform-V2")
        self.assertEqual(self.subs[uid(5)],"Policy-dev-V2-PROD")
        self.call("verify")

    def test_wrong_tenant(self):
        self.tenant=uid(18)
        with self.assertRaisesRegex(ValueError,"Wrong tenant"):
            self.call("stage")
        self.assertFalse(self.writes)

    def test_corrupt_plan(self):
        with self.assertRaisesRegex(ValueError,"reviewed SHA"):
            self.call("stage",apply="wrong")
        self.assertFalse(self.writes)

    def test_depth_and_collision(self):
        b,c=m.load("source.json"),m.load("mapping.json")
        b["groups"]["Policy-dev"]["depth"]=6
        c["snapshot"]=m.digest(b)
        with self.assertRaisesRegex(ValueError,"Depth"):
            m.build(b,c)
        c["groups"][m.SOURCE]["id"]=m.SOURCE.lower()
        with self.assertRaisesRegex(ValueError,"collision"):
            m.build(b,c)

    def test_conflict(self):
        self.parents[m.SOURCE+"-V2"]=uid(1)
        self.labels[m.SOURCE+"-V2"]="existing"
        with self.assertRaisesRegex(ValueError,"already exists"):
            self.call("stage")
        self.assertFalse(self.writes)

    def test_pim(self):
        self.add("roleAssignmentScheduleInstances",uid(50),dict(scope=m.MG+m.SOURCE,assignmentType="Activated"))
        with self.assertRaisesRegex(ValueError,"PIM"):
            self.call("stage")
        self.assertFalse(self.writes)

    def test_gates_and_drift(self):
        self.call("stage")
        self.call("verify")
        with self.assertRaisesRegex(ValueError,"Environment"):
            self.call("move",environment="PROD")
        with self.assertRaisesRegex(ValueError,"external"):
            self.call("move",external_reviewed=False)
        self.objects[m.MG+m.SOURCE+"-V2"+m.AUTH+m.PA+"/assign"]["properties"]["enforcementMode"]="DoNotEnforce"
        with self.assertRaisesRegex(ValueError,"drift"):
            self.call("move")
        self.assertEqual(self.subs[uid(4)],"ALZ-LandingZones-ITGP-OCP")

    def test_custom_dependency(self):
        self.call("stage")
        self.call("verify")
        path="/subscriptions/"+uid(4)+m.AUTH+m.RA+"/"+uid(12)
        self.objects[path]=dict(id=path,properties=dict(roleDefinitionId=m.AUTH+m.RD+"/"+uid(8),principalId=uid(13)))
        with self.assertRaisesRegex(ValueError,"dependency"):
            self.call("move")

    def test_untrusted_pagination(self):
        with self.assertRaisesRegex(ValueError,"pagination"):
            m.rest("https://example.org/next")

if __name__ == "__main__":
    unittest.main()
