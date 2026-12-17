"""QUAL management group migration. Python 3.10+ and Azure CLI, public cloud."""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from urllib.parse import quote, urlsplit
import uuid

ARM = "https://management.azure.com"
MG = "/providers/Microsoft.Management/managementGroups/"
AUTH = "/providers/Microsoft.Authorization/"
SOURCE = "AZURE-LANDING-ZONE"
MGV = "2020-05-01"
RD, PD, PS, PA, PE, RA = ("roleDefinitions", "policyDefinitions", "policySetDefinitions",
                         "policyAssignments", "policyExemptions", "roleAssignments")
VERS = {RD:"2022-04-01", PD:"2025-03-01", PS:"2025-03-01", PA:"2025-03-01",
        PE:"2022-07-01-preview", RA:"2022-04-01"}
GUID = r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}"
ENV = ("NON-PROD", "PROD")
STATE = Path("qual-state")
SCOPE = re.compile(re.escape(MG) + r"([^/\s'\"?#,;)\]]+)", re.I)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def guid(s):
    require(isinstance(s, str) and re.fullmatch(GUID, s, re.I), f"Invalid GUID: {s}")
    return s.lower()


def group_id(s):
    require(isinstance(s, str) and re.fullmatch(r"[a-zA-Z0-9._()-]{1,90}", s)
            and not s.endswith(".") and s != "..", f"Check management group ID: {s}")
    return s


def encode(data):
    return json.dumps(data, sort_keys=True, ensure_ascii=False)


def digest(obj):
    return hashlib.sha256(encode(obj).encode()).hexdigest()


def save(file, data):
    path = STATE / file
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False)+"\n", encoding="utf-8")
    tmp.replace(path)


def load(file):
    return json.loads((STATE / file).read_text(encoding="utf-8"))


def log(action, **info):
    stamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
    with (STATE / "events.jsonl").open("a", encoding="utf-8") as f:
        print(encode(dict(utc=stamp, action=action, **info)), file=f, flush=True)
        os.fsync(f.fileno())


def az(*args, missing=False):
    p = subprocess.run(["az", *args, "--only-show-errors", "-o", "json"],
                       text=True, capture_output=True, timeout=300)
    if p.returncode:
        # A denied read or an ambiguous error must never turn into a create.
        if missing and re.search(r'(?i)\b(404 Not Found|ManagementGroupNotFound|ResourceNotFound|GroupNotFound)\b|ERROR: Not Found\(', p.stderr):
            return None
        raise RuntimeError(p.stderr.strip()[:1600])
    return json.loads(p.stdout) if p.stdout.strip() else {}


def rest(path, version=None, query="", body=None, missing=False):
    url = ARM+path+"?api-version="+version+query if version else path
    parts = urlsplit(url)
    require(parts.scheme == "https" and parts.netloc.lower() == "management.azure.com",
            "Unexpected ARM pagination URL")
    if body is None:
        return az("rest", "--method", "get", "--url", url, "--headers",
                  "Cache-Control=no-cache", missing=missing)
    with tempfile.TemporaryDirectory(dir=STATE) as folder:
        f = Path(folder)/"body.json"
        f.write_text(json.dumps(body), encoding="utf-8")
        log("put", path=path, sha256=digest(body))
        return az("rest", "--method", "put", "--url", url, "--headers",
                  "Content-Type=application/json", "--body", "@"+str(f.resolve()))


def listing(scope, kind, query=""):
    page = rest(scope+AUTH+kind, VERS.get(kind,"2020-10-01"), query)
    seen = set()
    while True:
        yield from page["value"]
        link = page.get("nextLink")
        if not link:
            break
        require(link not in seen, "ARM pagination loop")
        seen.add(link)
        page = rest(link)


def account():
    tenant, client, sp = [guid(os.environ[k]) for k in
                          ("AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_SP_OBJECT_ID")]
    a = az("account", "show")
    require(a["environmentName"] == "AzureCloud" and guid(a["tenantId"]) == tenant
            and a["user"]["type"].lower() == "serviceprincipal"
            and a["user"]["name"].lower() == client, "Wrong tenant, SP or cloud")
    require(client != sp, "Use the enterprise application object ID for AZURE_SP_OBJECT_ID")
    return dict(tenant=tenant, client=client, sp=sp)


def get_group(name, tree=False, missing=False):
    return rest(MG+group_id(name), MGV, "&$expand=children&$recurse=true" if tree else "",
                missing=missing)


def parent(obj):
    return obj["properties"]["details"]["parent"]["id"].lower()


def tree(root, tenant):
    obj = get_group(root, True)
    p = obj["properties"]
    require(parent(obj) == (MG+tenant).lower() and guid(p["tenantId"]) == tenant
            and obj["name"].lower() == root.lower(), f"{root} must be directly under tenant root")
    groups, subs = {}, {}

    def visit(name, label, above, depth, children):
        group_id(name)
        require(depth <= 6 and name not in groups, f"Depth or duplicate: {name}")
        groups[name] = dict(parent=above, depth=depth, display=label)
        for c in sorted(children or [], key=lambda i: i["id"].lower()):
            if c["id"].lower().startswith("/subscriptions/"):
                sid = guid(c["id"].split("/")[-1])
                require(sid not in subs, "Duplicate subscription")
                subs[sid] = dict(source=name, display=c.get("displayName", ""))
            else:
                require(c["id"].lower() == (MG+c["name"]).lower(), "Unexpected child type")
                visit(c["name"], c["displayName"], name, depth+1, c.get("children"))
    visit(root, p["displayName"], tenant, 1, p.get("children"))
    return groups, subs


def direct(scope, kind):
    # Filter by resource ID as Azure lists can also return inherited or nested items.
    prefix = (scope+AUTH+kind+"/").lower()
    result = {}
    for item in listing(scope, kind, "&$filter=atScope()" if kind in (PA, RA) else ""):
        prop = item["properties"]
        if kind == RD:
            if prop.get("type", "").lower() != "customrole" or scope.lower() not in [
                    s.lower() for s in prop["assignableScopes"]]:
                continue
        elif item["id"].lower() != prefix+item["name"].lower():
            continue
        key = item["name"].lower()
        require(key not in result, f"Duplicate {kind} {key}")
        result[key] = item
    return dict(sorted(result.items()))


def guard_schedules(groups):
    # A PIM activation must never be made permanent by copying a live assignment.
    for name in groups:
        scope = MG+name
        for item in listing(scope,"roleAssignmentScheduleInstances","&$filter=atScope()"):
            p = item["properties"]
            if p["scope"].lower() == scope.lower():
                require(not p.get("endDateTime") and p["assignmentType"] == "Assigned",
                        "Temporary/PIM assignment. Reconcile before staging: "+item["id"])


def inventory(groups):
    data = {}
    for name in groups:
        data[name] = {k:direct(MG+name, k) for k in VERS}
        print(name, " ".join(f"{k}={len(v)}" for k,v in data[name].items() if v), flush=True)
    return data


def discover(identity):
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(not any(STATE.iterdir()), "Use a fresh --state directory for discovery")
    groups, subs = tree(SOURCE, identity["tenant"])
    require(len(groups)>1 and subs, "Unexpected empty tree. Check visibility of the SP")
    data = inventory(groups)
    base = dict(identity=identity, groups=groups, subscriptions=subs, governance=data)
    save("source.json", base)
    reference = {SOURCE:10, "ALZ-LandingZones":7, "ALZ-LandingZones-ITGP-OCP":1,
                 "Dynamics-Management-Group":7, "ALZ-Platform":1, "ALZ-Sandbox":74}
    observed = {g.lower():len(v[PA]) for g,v in data.items()}
    save("policy-counts.json", {g:dict(document=n,azure=observed.get(g.lower()))
                                for g,n in reference.items()})
    for g,n in reference.items():
        if observed.get(g.lower()) != n:
            print("REVIEW policy count",g,"document",n,"Azure",observed.get(g.lower()))
    mapping = {}
    for name, g in groups.items():
        new = name+"-V2"
        ancestor = name
        while groups[ancestor]["depth"] > 2:
            ancestor = groups[ancestor]["parent"]
        split = (ancestor.lower() == "alz-landingzones" and "decommissioned" not in name.lower()
                 and any(s["source"] == name for s in subs.values()))
        mapping[name] = dict(id=new, display=g["display"]+(" V2" if name == SOURCE else ""),
                             environments={e:new+"-"+e for e in ENV} if split else {})
    save("mapping.json", dict(snapshot=digest(base), groups=mapping,
                             subscriptions={sid:dict(**s, environment="HOLD") for sid,s in subs.items()}))
    print(len(groups), "groups,", len(subs), "subscriptions. Review mapping.json and source.json.")


def direct_groups(base, config):
    groups = {name:dict(id=g["id"], display=g["display"], subscriptions={})
              for name,g in config["groups"].items() if not g["environments"]}
    for sid, sub in base["subscriptions"].items():
        if sub["source"] in groups:
            groups[sub["source"]]["subscriptions"][sid] = dict(
                display=sub["display"], environment=config["subscriptions"][sid]["environment"])
    return groups


def import_direct_groups(base, config, plan):
    require(plan["snapshot"] == digest(base), "Wrong plan snapshot")
    expected = direct_groups(base, config)
    edited = plan["directGroups"]
    require(edited.keys() == expected.keys(), "Direct group list changed")
    for name, group in edited.items():
        require(group.keys() == expected[name].keys(), "Unexpected fields on "+name)
        children = group["subscriptions"]
        require(children.keys() == expected[name]["subscriptions"].keys(),
                "Subscription parent changed on "+name)
        config["groups"][name].update(id=group["id"], display=group["display"])
        for sid, sub in children.items():
            require(sub.keys() == {"display","environment"} and
                    sub["display"] == base["subscriptions"][sid]["display"],
                    "Only subscription environment is editable: "+sid)
            config["subscriptions"][sid]["environment"] = sub["environment"]


def build(base, config):
    require(config["snapshot"] == digest(base), "Snapshot mismatch")
    old, targets, moves = base["groups"], {}, {}
    mapping = config["groups"]
    tenant = base["identity"]["tenant"]
    used = {n.lower() for n in old} | {tenant}
    require(mapping.keys() == old.keys(), "Missing or unknown source group")
    def add(name, label, above, depth):
        group_id(name)
        require(depth<=6 and name.lower() not in used, f"Depth or ID collision: {name}")
        require(isinstance(label,str) and 0<len(label.strip())<=256, f"Invalid display: {name}")
        targets[name] = dict(parent=above, depth=depth, display=label)
        used.add(name.lower())
    destinations = {}
    classified_parents = {sub["source"] for sub in config["subscriptions"].values()
                          if sub["environment"] in ENV}
    for name, g in sorted(old.items(), key=lambda row: row[1]["depth"]):
        m = mapping[name]
        above = tenant if name == SOURCE else mapping[g["parent"]]["id"]
        add(m["id"], m["display"], above, g["depth"])
        envs = m["environments"]
        require(isinstance(envs,dict) and (not envs or set(envs)==set(ENV)), name+" needs both environments")
        if not envs and name in classified_parents:
            envs = {e:m["id"]+"-"+e for e in ENV}
        destinations[name] = dict(envs)
        if not m["environments"]:
            destinations[name]["DIRECT"] = m["id"]
        for e, target in envs.items():
            add(target, e, m["id"], g["depth"]+1)
    require(config["subscriptions"].keys() == base["subscriptions"].keys(), "Subscription list changed")
    for sid, sub in config["subscriptions"].items():
        src, env = sub["source"], sub["environment"]
        require(src == base["subscriptions"][sid]["source"], f"Wrong source {sid}")
        choices = destinations[src]
        require(env == "HOLD" or env in choices, f"Bad mapping for {sid}: {env}")
        moves[sid] = dict(source=src, target=choices.get(env), environment=env)
    return targets, moves


def translate(value, groups, roles):
    """Translate only complete ARM group path segments and known custom role GUIDs."""
    if isinstance(value, dict):
        return {k:translate(v, groups, roles) for k,v in value.items()}
    if isinstance(value, list):
        return [translate(v, groups, roles) for v in value]
    if not isinstance(value, str):
        return value
    def replace(m):
        return MG+groups[m[1].lower()] if m[1].lower() in groups else m[0]
    value = SCOPE.sub(replace, value)
    for old,new in roles.items():
        value = re.sub(r"(?i)(?<![0-9a-f-])"+old+r"(?![0-9a-f-])", new, value)
    return value


def normalized(kind, item):
    p = {k:v for k,v in item["properties"].items() if v is not None}
    for k in ("createdBy","createdOn","updatedBy","updatedOn","createdAt","updatedAt",
              "scope","id","effectiveDefinitionVersion","latestDefinitionVersion","instanceId"):
        p.pop(k, None)
    if isinstance(p.get("metadata"), dict):
        p["metadata"] = {k:v for k,v in p["metadata"].items()
                         if k not in ("createdBy","createdOn","updatedBy","updatedOn")}
        if not p["metadata"]:
            p.pop("metadata")
    result = {"properties":p}
    if kind == PA:
        require(p.get("assignmentType","Custom") in ("Custom","NotSpecified"),
                "Review system assignment "+item.get("id",""))
        identity = item.get("identity") or {}
        typ = identity.get("type","None")
        if typ == "SystemAssigned":
            result["identity"] = {"type":typ}
        elif typ == "UserAssigned":
            result["identity"] = {"type":typ, "userAssignedIdentities":
                                   {k:{} for k in identity["userAssignedIdentities"]}}
        else:
            require(typ == "None", "Unsupported identity type: "+typ)
        if item.get("location"):
            result["location"] = item["location"]
        p.setdefault("enforcementMode","Default")
        for key in ("notScopes","nonComplianceMessages","parameters","overrides","resourceSelectors"):
            if not p.get(key):
                p.pop(key,None)
    if kind == RA:
        require(p.get("principalType") in ("User","Group","ServicePrincipal","ForeignGroup"),
                "Check unresolved principal on "+item.get("id","role assignment"))
        require(not p.get("delegatedManagedIdentityResourceId"), "Review delegated role manually")
        p = {k:v for k,v in p.items() if k in ("roleDefinitionId","principalId","principalType",
                                                "condition","conditionVersion","description")}
        guid(p["principalId"])
        if p.get("condition"):
            require(p.get("conditionVersion"), "Missing ABAC condition version")
        result["properties"] = p
    if kind == RD:
        result["properties"] = {k:p[k] for k in ("roleName","permissions","assignableScopes","type","description")
                                if k in p}
    return result


def make_specs(base, config, principals=None):
    """Construct a deterministic plan. Resolve system identities after policy creation."""
    mapping = {k.lower():v["id"] for k,v in config["groups"].items()}
    roles, ids, specs = {}, {}, []
    principals = principals or {}
    for src, data in base["governance"].items():
        target = mapping[src.lower()]
        for oid, role in data[RD].items():
            require([s.lower() for s in role["properties"]["assignableScopes"]] == [(MG+src).lower()],
                    "Custom role with multiple scopes requires review: "+oid)
            roles[guid(oid)] = str(uuid.uuid5(uuid.NAMESPACE_URL, (MG+target+"/"+oid).lower()))
        for name, a in data[PA].items():
            identity = a.get("identity") or {}
            if identity.get("type") == "SystemAssigned":
                old = guid(identity["principalId"])
                ids[old] = [target, name]
    for kind in VERS:
        for src, data in base["governance"].items():
            target = mapping[src.lower()]
            for key, item in data[kind].items():
                name = item["name"]
                require(name not in (".","..") and "/" not in name, "Invalid ARM resource name")
                body = normalized(kind,item)
                prop = body["properties"]
                if kind == RD:
                    name = roles[guid(key)]
                    prop["roleName"] += " ["+target+"]"
                if kind == RA:
                    old = guid(prop["principalId"])
                    if old == base["identity"]["sp"]:
                        # Dedicated temporary operator. Never clone its direct access.
                        continue
                    if old in ids:
                        prop["principalId"] = principals.get(old, "RESOLVE_AFTER_STAGE:"+old)
                    name = str(uuid.uuid5(uuid.NAMESPACE_URL, (MG+target+"/"+key).lower()))
                if kind == PA and any(s.lower().startswith("/subscriptions/")
                                      for s in prop.get("notScopes",[])):
                    # Preserve exclusions exactly. Validate ARM accepts them before cutover.
                    print("Review subscription exclusions:", item["id"], file=sys.stderr)
                body = translate(body, mapping, roles)
                specs.append(dict(group=target, kind=kind, name=name, body=body, source=item["id"]))
    return specs, ids, roles


def ensure_groups(targets, create):
    for name,g in targets.items():
        obj = get_group(name, missing=True)
        if obj is None and create:
            print("Creating", name, flush=True)
            rest(MG+name, MGV, body={"properties":{"displayName":g["display"],
                 "details":{"parent":{"id":MG+g["parent"]}}}})
            for _ in range(24):
                time.sleep(5)
                obj = get_group(name, missing=True)
                if obj:
                    break
        require(obj and parent(obj) == (MG+g["parent"]).lower()
                and obj["properties"]["displayName"] == g["display"], "Missing or conflicting group "+name)


def resolve(base, cfg):
    _, ids, _ = make_specs(base, cfg)
    result = {}
    seen = {}
    for old,(target,name) in ids.items():
        if target not in seen:
            seen[target] = direct(MG+target, PA)
        a = seen[target].get(name)
        require(a and (a.get("identity") or {}).get("principalId"),
                "Missing new policy identity. Wait and retry stage: "+target+"/"+name)
        result[old] = guid(a["identity"]["principalId"])
        require(result[old] != old, "Unexpected reuse of system identity")
    return result


def same(kind, obj, body):
    actual = normalized(kind, obj)
    if kind == RA:
        # ARM can expand the role scope, but the role GUID must be identical.
        expected = json.loads(encode(body))
        for val in (actual,expected):
            p = val["properties"]
            p["roleDefinitionId"] = guid(p["roleDefinitionId"].split("/")[-1])
            p["principalId"] = guid(p["principalId"])
        return actual == expected
    return actual == body


def sync(base, cfg, targets, write):
    specs, ids, _ = make_specs(base,cfg)
    for kind in VERS:
        if kind == RA and ids:
            new_ids = resolve(base,cfg)
            save("identities.json",new_ids)
            specs,_,_ = make_specs(base,cfg,new_ids)
        expected = {group:{} for group in targets}
        for s in specs:
            if s["kind"] == kind:
                expected[s["group"]][s["name"].lower()] = s
        for group, items in expected.items():
            present = direct(MG+group,kind)
            for key in present.keys()-items.keys():
                p = present[key]["properties"]
                if kind == RA and p["principalId"].lower() == base["identity"]["sp"]:
                    print("Review temporary SP grant:",present[key]["id"])
                    continue
                raise ValueError("Unexpected target resource: "+present[key]["id"])
            for key,s in items.items():
                path = MG+group+AUTH+kind+"/"+quote(s["name"],safe="-._()")
                if key in present:
                    require(same(kind,present[key],s["body"]), "Target drift, inspect "+path)
                elif write:
                    print("Creating",path,flush=True)
                    rest(path,VERS[kind],body=s["body"])
                else:
                    raise ValueError("Missing "+path)
    print("Staging complete. Run verify after propagation." if write else "Direct governance matched.")


def validate_tree(base, cfg, targets, moves, require_target=True):
    tenant = base["identity"]["tenant"]
    src, left = tree(SOURCE,tenant)
    require(src == base["groups"], "Source groups changed")
    new = cfg["groups"][SOURCE]["id"]
    if require_target:
        actual, right = tree(new,tenant)
        require(actual == targets, "Unexpected target tree. Check parent, display name and propagation")
    else:
        right = {}
        if get_group(new, missing=True):
            actual,right = tree(new,tenant)
            require(all(targets.get(k) == v for k,v in actual.items()), "Conflicting target tree")
    require(not left.keys() & right.keys() and left.keys() | right.keys() == moves.keys(),
            "Subscription inventory changed or propagation incomplete")
    for sid, move in moves.items():
        if sid in right:
            require(right[sid]["source"] == move["target"], "Unexpected target for "+sid)
        else:
            require(left[sid]["source"] == move["source"], "Unexpected origin for "+sid)
    return set(right)


def dependencies(base, sid, roles, ids):
    """Block known references which a management group clone cannot repair."""
    scope = "/subscriptions/"+sid
    old_scopes = [(MG+n+"/").lower() for n in base["groups"]]
    for kind in (PA,PE,RA):
        for item in listing(scope, kind):
            if not item["id"].lower().startswith(scope.lower()+"/"):
                continue
            p = item["properties"]
            if kind == RA:
                require(p["roleDefinitionId"].split("/")[-1].lower() not in roles
                        and p["principalId"].lower() not in ids,
                        "Reconcile subscription/RG role dependency before moving: "+item["id"])
            else:
                text = encode(p).lower()
                require(not any(s in text for s in old_scopes),
                        "Reconcile subscription policy or exemption: "+item["id"])


def relocate(base, sid, origin, destination, operation):
    tenant = base["identity"]["tenant"]
    def attached(group):
        obj = rest(MG+group, MGV, "&$expand=children")
        return any(c["id"].lower() == "/subscriptions/"+sid for c in obj["properties"].get("children") or [])
    require(attached(origin) and not attached(destination), "Parent changed or cache stale: "+sid)
    info = dict(subscription=sid, origin=origin, destination=destination, tenant=tenant)
    log(operation+"-start", **info)
    az("account","management-group","subscription","add","--name",destination,"--subscription",sid)
    for _ in range(36):
        time.sleep(5)
        if attached(destination) and not attached(origin):
            log(operation+"-confirmed", **info)
            print(operation, sid, "=>", destination)
            return
    raise RuntimeError("Move submitted, result uncertain. Check both parents after propagation: "+sid)


def run(args):
    global STATE
    STATE = Path(args.state)
    action = args.action
    if action == "discover":
        return discover(account())
    base, cfg = load("source.json"), load("mapping.json")
    importing = getattr(args,"from_plan",False)
    if importing:
        require(action == "plan", "--from-plan requires plan")
        import_direct_groups(base,cfg,load("plan.json"))
    targets, moves = build(base,cfg)
    specs, ids, roles = make_specs(base,cfg)
    plan = dict(directGroups=direct_groups(base,cfg), identity=base["identity"], targets=targets, subscriptions=moves, writes=specs,
                policyPrincipals=ids, customRoles=roles, snapshot=cfg["snapshot"])
    token = digest(plan)
    if action == "plan":
        if importing:
            if (STATE/"stage.json").exists():
                require(load("stage.json")["groups"] == digest(targets),
                        "Target hierarchy already staged. Keep its IDs, names and environment groups.")
            save("mapping.json",cfg)
        save("plan.json",plan)
        print(f"{len(targets)} target MGs, {len(specs)} governance objects")
        for label in ("HOLD",*ENV,"DIRECT"):
            print(label, sum(m["environment"]==label for m in moves.values()))
        print("Review plan.json. SHA256:",token)
        return
    require(account() == base["identity"], "Tenant or SP changed")
    root = cfg["groups"][SOURCE]["id"]
    marker = STATE/"stage.json"
    if action in ("stage","move","rollback"):
        require(args.apply == token and load("plan.json") == plan,
                "Run plan and supply the reviewed SHA256 using --apply")
    if action in ("move","rollback","preflight"):
        sid = guid(args.subscription)
        require(sid in moves and moves[sid]["target"], "Unknown or HOLD subscription")
        m = moves[sid]
        require(args.environment == m["environment"], "Environment confirmation mismatch")
        if action == "preflight":
            guard_schedules(base["groups"])
            dependencies(base,sid,roles,ids)
            print("No covered PIM or subscription reference conflicts detected for",sid)
            return
        if action == "rollback":
            # Emergency return does not depend on target governance parity.
            require(marker.exists() and load("stage.json")["root"] == root, "Wrong migration")
            history = [json.loads(line) for line in (STATE/"events.jsonl").read_text().splitlines()]
            require(any(e["action"]=="move-start" and e["subscription"]==sid and
                        e["origin"]==m["source"] and e["destination"]==m["target"]
                        for e in history), "No matching move in local journal")
            for n, g in ((m["source"],base["groups"]), (m["target"],targets)):
                while n in g:
                    require(parent(get_group(n)) == (MG+g[n]["parent"]).lower(), "Rollback path changed")
                    n = g[n]["parent"]
            return relocate(base,sid,m["target"],m["source"],action)
        require(args.external_reviewed, "Review external permissions, policies, PIM and Terraform first")
        require(load("verified.json")["plan"] == token, "Run verify for this plan")
    if action == "stage":
        require(args.governance_reviewed, "Check PIM, SP grants, ABAC, roles and policies first")
        guard_schedules(base["groups"])
        if not marker.exists():
            # Never adopt IDs from outside this campaign or reparent an existing group.
            require(get_group(root,missing=True) is None, "Target root already exists")
            for name in targets:
                require(get_group(name,missing=True) is None, "Group ID in use: "+name)
            require(not validate_tree(base,cfg,targets,moves,False), "Target must be empty")
            require(inventory(base["groups"]) == base["governance"], "Source drift. Reassess snapshot")
            save("stage.json",dict(root=root, groups=digest(targets),snapshot=cfg["snapshot"]))
        else:
            require(load("stage.json") == dict(root=root,groups=digest(targets),snapshot=cfg["snapshot"]),
                    "Cannot change staged group IDs or parentage")
            require(not validate_tree(base,cfg,targets,moves,False), "Stop staging after cutover begins")
            require(inventory(base["groups"]) == base["governance"], "Source governance changed")
        ensure_groups(targets,True)
        require(not validate_tree(base,cfg,targets,moves), "Target contains subscriptions")
        return sync(base,cfg,targets,True)
    require(load("stage.json") == dict(root=root,groups=digest(targets),snapshot=cfg["snapshot"]),
            "Wrong campaign")
    moved = validate_tree(base,cfg,targets,moves)
    if action == "status":
        for sid,m in moves.items():
            print(sid, m["environment"], "TARGET" if sid in moved else "SOURCE",
                  m["target"] if sid in moved else m["source"])
        return
    guard_schedules(base["groups"])
    require(inventory(base["groups"]) == base["governance"], "Source governance drift")
    sync(base,cfg,targets,False)
    if action == "verify":
        save("verified.json",dict(plan=token, moved=sorted(moved)))
        print("Tree and direct MG objects checked. External review still required.")
        return
    if sid in moved:
        print("Already under expected target",sid)
        return
    dependencies(base,sid,roles,ids)
    relocate(base,sid,m["source"],m["target"],action)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    parser.add_argument("action", choices=["discover","plan","preflight","stage","verify","status","move","rollback"])
    parser.add_argument("--from-plan", action="store_true", help="Import edited directGroups and regenerate plan")
    parser.add_argument("--state", default="qual-state", help="Private working directory")
    parser.add_argument("--apply", help="Reviewed plan SHA256, required for every write")
    parser.add_argument("--subscription", help="One explicit subscription GUID")
    parser.add_argument("--environment", choices=[*ENV,"DIRECT"])
    parser.add_argument("--governance-reviewed", action="store_true", help="Approve exact direct MG grants and policies")
    parser.add_argument("--external-reviewed", action="store_true", help="Confirm external dependencies and readiness")
    args = parser.parse_args()
    require(bool(args.subscription and args.environment) if args.action in ("move","rollback","preflight")
            else not (args.subscription or args.environment), "Use --subscription AND --environment only with preflight, move or rollback")
    run(args)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, RuntimeError, subprocess.SubprocessError) as e:
        sys.exit("STOP: "+str(e))
