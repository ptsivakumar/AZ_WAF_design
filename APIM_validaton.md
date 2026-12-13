# Central APIM — WAF coverage verification runbook

**Owner:** CCoE (Siva) · **Version:** 0.2 draft · **Date:** 13 December 2026
**Scope:** the central API Management service (WE, EUS, SEA), the 7 Application Gateways in front of it, every WAF policy attached to them, and every backend application APIM calls.
**Companion files:** `APIM_WAF_Path_Validation.kql` (the same queries as one pack) · "APIM gateway paths and WAF modes" overview (live config, 11 Dec 2026)

---

## How to use this runbook

Work through the phases in order. Each step says **where** to look (portal or query), **what passes**, and leaves a line to **record** the result and the evidence (screenshot name, query export, or ticket). Do not skip Phase 0: without logs, Phase 9 returns nothing, and nothing looks the same as clean.

Each step ends in one of: **PASS** · **FAIL** (open a finding in section 12) · **EXCEPTION** (a decision exists, with a reference) · **N/A** (say why).

### What we are trying to prove

The APIM service is shared by several backend applications, so "all requests go through the WAF" is really three separate claims. All three must hold.

| Claim | Statement | Proved by |
|---|---|---|
| **C1** | No request reaches APIM except through an Application Gateway listener, or through an internal route that has been explicitly approved. | Phases 2, 3, 9 |
| **C2** | No request reaches a backend application except through APIM, or through an approved route. | Phase 7 |
| **C3** | Every request that passes a gateway is inspected by a WAF policy in **Prevention**, with no gap in path mapping, body inspection, exclusions or Allow rules — or the gap has a recorded exception. | Phases 4, 5, 6, 8 |

### The picture

```mermaid
flowchart TB
    U[Internet users / partners<br/>api.munichre.com, api-prod*, api-test*, api-dev*]
    T[Tenable scanners<br/>api-scan*]
    I[Internal callers<br/>on-prem, VNets, AVS]

    subgraph AGW["Application Gateway WAF_v2 x7  (WE / EUS / SEA)"]
      L1[API listeners]:::cp
      L2[Scan listener<br/>Tenable policy]:::weak
      PM{{Path map<br/>first match wins}}:::cp
      P1[Whitelist<br/>Prevention]
      P2[Detection group<br/>+ bdap AI, mremailrelay]:::weak
      SK[Sinkhole 502]
    end

    D[[Direct to APIM?<br/>azure-api.net, private endpoints, VNet]]:::bad
    APIM[(API Management<br/>WE / EUS / SEA)]
    B1[Backend app A]
    B2[Backend app B]
    B3[Backend app ...]
    BD[[Direct to backend?]]:::bad
    LOG[(Log Analytics<br/>APIM + gateway logs)]

    U --> L1 --> PM
    PM --> P1 --> APIM
    PM --> P2 --> APIM
    PM --> SK
    T --> L2 --> APIM
    U -.-> D -.-> APIM
    I -.-> D
    APIM --> B1 & B2 & B3
    U -.-> BD -.-> B1
    APIM -.-> LOG

    classDef bad fill:#FCEBEB,stroke:#A32D2D,color:#501313
    classDef weak fill:#FAEEDA,stroke:#854F0B,color:#412402
    classDef cp fill:#EEEDFE,stroke:#534AB7,color:#26215C
```

Dashed red = a route that must not exist, or must be an approved exception. Amber = traffic passes a WAF that only logs, or is heavily relaxed. Purple = the decision points where loopholes usually hide.

---

## Current state vs recommended

Both diagrams use the same layout, so each box can be compared directly. Green = OK, amber = logs only or not yet verified, red = a gap.

### Current state (live configuration read 11 Dec 2026)

![Current state](APIM_WAF_Current_State.png)

### Recommended state (after the fixes in section 13)

![Recommended state](APIM_WAF_Recommended_State.png)

### What changes, and how this runbook proves it

| # | Area | Current | Recommended | Finding | Verify in |
|---|---|---|---|---|---|
| 1 | Routes into APIM | Network mode, NSG and private endpoints **not yet verified** | APIM in an **Internal** VNet in all three regions; APIM subnet NSG allows 443 only from the gateway subnets; every private endpoint on an approved list | F10 | 2.1–2.5, 9.1–9.3 |
| 2 | Routes into backends | **Not yet verified** for any of the backend applications | Each backend accepts traffic only from APIM (private endpoint, access restrictions, internal load balancer or firewall rule) | F11 | 7.1–7.2 |
| 3 | Path order | First listed path wins; the overview assumes the most specific wins; order not checked | Specific paths listed above wildcards; an effective-policy report per API on every gateway | F1 | 4.1, 4.2, 8.6 |
| 4 | Public API paths | 38 in Prevention; 13 in Detection ("already have WAF"); `/ciam/*` in Detection | Every public API in Prevention under one baseline; Detection only as a time-boxed tuning exception | F3, F6 | 5.1.2, 7.3, 9.4 |
| 5 | bdap AI paths | Detection, and 8 request-body fields excluded from 202 rules | Prevention, with exclusions scoped to named rules and fields | F4 | 5.3.3, 9.4 |
| 6 | `/mremailrelay/*`, `/gdl/*` | Detection in prod, Prevention in test | Same mode in every environment — Prevention | F7 | 4.4.2 |
| 7 | Request body | 128 KB inspected, size enforcement off, 2,048 MB uploads — the rest of a larger body is not inspected | 2 MB inspected, size enforcement on; the few paths that need large uploads get their own policy | F2 | 5.1.4, 8.9, 9.5 |
| 8 | Scan listener | Forwards to prod APIM with 204 rules relaxed; one IP rule; Tenable cloud ranges are shared across Tenable customers | Own scanner IPs, or the listener enabled only during scan windows, or scanning through the normal listener | F5 | Phase 6, 8.10, 9.7 |
| 9 | Region consistency | Test SEA missing two paths that WE and EUS have | Identical path maps per environment, generated from one source | F8 | 4.4.1 |
| 10 | Unattached policies | `waf-ciam-prod-*` attached to nothing | Attached to `/ciam/*`, or deleted | F6 | 5.1.6 |
| 11 | Configuration management | Not in Terraform (#62); a pipeline apply would revert manual fixes | Terraform for gateways, path maps and policies; Azure Policy to hold the line | F9 | 10.1, 10.3 |
| 12 | Monitoring | Logs collected; no alert for traffic that bypasses the gateways | Hourly alert on query 9.1; monthly Detection report from query 9.4; runbook re-run quarterly | — | 10.2, 10.5 |

**Order of work.** Rows 1 and 2 come first: if either fails, every API on the shared service, or a backend behind it, can be reached without a WAF, and nothing in rows 3–8 compensates. Rows 3–8 then make the WAF actually block. Rows 9–12 stop the fixes drifting back.

---

## Phase 0 — Prerequisites

### 0.1 Access

| Need | For | Have it? |
|---|---|---|
| Reader on every subscription holding APIM, the gateways, WAF policies and backends (MR-APIM-PRD, MR-APIM-TST, dev, and each backend subscription) | Portal, Resource Graph | ☐ |
| Log Analytics Reader on the workspace receiving APIM and gateway logs | Phase 9 | ☐ |
| Azure PowerShell (Az.Network, Az.ApiManagement) or Cloud Shell | Phases 1, 4 | ☐ |
| A machine **outside** the corporate network and outside the Azure VNets (Azure Cloud Shell works: its egress is public Azure, not our network) | Phases 2, 7, 8 | ☐ |
| Written agreement from security and a heads-up to the SOC before Phase 8 — the probes trigger WAF alerts | Phase 8 | ☐ |

> **Scope check.** Resource Graph only returns what your identity can read. Run this first and compare the count with the real number of subscriptions:
> ```kusto
> resourcecontainers
> | where type =~ "microsoft.resources/subscriptions"
> | summarize visibleSubscriptions = count()
> ```

### 0.2 Logs exist and land in one place

| Step | Where | Pass when | Result / evidence |
|---|---|---|---|
| 0.2.1 | APIM → Monitoring → Diagnostic settings | **GatewayLogs** sent to the central workspace (resource-specific table `ApiManagementGatewayLogs` preferred) | |
| 0.2.2 | Each of the 7 gateways → Monitoring → Diagnostic settings | **Access log** and **Firewall log** sent to the same workspace | |
| 0.2.3 | Log Analytics → Logs: `ApiManagementGatewayLogs \| take 5` and `AGWAccessLogs \| take 5` | Both return rows from the last hour | |

If diagnostics go to `AzureDiagnostics` instead of resource-specific tables, adjust Phase 9 queries: `Category == "GatewayLogs"`, `"ApplicationGatewayAccessLog"`, `"ApplicationGatewayFirewallLog"`, with `_s` / `_d` suffixed columns.

### 0.3 Facts to collect before starting

Fill in once; later steps refer to these.

| Fact | Value |
|---|---|
| APIM service name(s) and resource group | |
| APIM regions | WE / EUS / SEA |
| The 7 gateway names, region, environment | |
| Gateway subnet CIDRs (all regions, all environments) | |
| APIM subnet(s), primary and additional regions | |
| Public frontend IPs of each gateway | |
| Public host names served (api.munichre.com, api-prod*, api-test*, api-devexternal, api-dev*, api-scan*…) | |

---

## Phase 1 — Inventory: what exists

You cannot prove coverage of things you have not listed. This phase produces four CSV files the later phases compare against each other.

### 1.1 Gateway path rules, in evaluation order

Application Gateway uses the **first** path in the path map that matches a request — not the most specific one. So order is part of the security configuration.

Run in PowerShell (repeat per subscription, or loop over subscriptions with `Set-AzContext`):

```powershell
$seq = 0
$pathRows = foreach ($gw in Get-AzApplicationGateway) {
  $gwPolicy = if ($gw.FirewallPolicy) { ($gw.FirewallPolicy.Id -split '/')[-1] } else { '(none)' }
  foreach ($map in $gw.UrlPathMaps) {
    $ruleOrder = 0
    foreach ($r in $map.PathRules) {
      foreach ($p in $r.Paths) {
        [pscustomobject]@{
          Gateway   = $gw.Name
          Region    = $gw.Location
          PathMap   = $map.Name
          Seq       = $seq++
          RuleOrder = $ruleOrder
          Rule      = $r.Name
          Path      = $p
          Pool      = ($r.BackendAddressPool.Id -split '/')[-1]
          WafPolicy = if ($r.FirewallPolicy) { ($r.FirewallPolicy.Id -split '/')[-1] } else { "(gateway) $gwPolicy" }
          DefaultPool = ($map.DefaultBackendAddressPool.Id -split '/')[-1]
        }
      }
      $ruleOrder++
    }
  }
}
$pathRows | Export-Csv appgw-path-rules.csv -NoTypeInformation
```

Note: `WafPolicy = (gateway)` means no path-level policy. If the **listener** has its own policy (step 3.3), that one applies instead of the gateway's.

### 1.2 Listeners and routing rules

Resource Graph Explorer (scope: Directory):

```kusto
resources
| where type =~ "microsoft.network/applicationgateways"
| mv-expand l = properties.httpListeners
| extend listenerId = tolower(tostring(l.id))
| project gateway = name, location, listenerId, listener = tostring(l.name),
          host = coalesce(tostring(l.properties.hostName), tostring(l.properties.hostNames)),
          protocol = tostring(l.properties.protocol),
          port = tostring(split(tostring(l.properties.frontendPort.id), "/")[-1]),
          frontend = tostring(split(tostring(l.properties.frontendIPConfiguration.id), "/")[-1]),
          listenerPolicy = tostring(split(tostring(l.properties.firewallPolicy.id), "/")[-1]),
          gatewayPolicy = tostring(split(tostring(properties.firewallPolicy.id), "/")[-1])
| join kind=leftouter (
    resources
    | where type =~ "microsoft.network/applicationgateways"
    | mv-expand r = properties.requestRoutingRules
    | project listenerId = tolower(tostring(r.properties.httpListener.id)),
              routingRule = tostring(r.name), ruleType = tostring(r.properties.ruleType),
              target = coalesce(tostring(split(tostring(r.properties.urlPathMap.id), "/")[-1]),
                                tostring(split(tostring(r.properties.backendAddressPool.id), "/")[-1]),
                                tostring(split(tostring(r.properties.redirectConfiguration.id), "/")[-1]))
  ) on listenerId
| project-away listenerId, listenerId1
| order by gateway asc, listener asc
```

Export as `appgw-listeners.csv`.

### 1.3 APIM APIs, their paths and their backends

APIM routes by API URL suffix; each API (or its policy) names a backend. This is the list of applications sharing the service.

```powershell
$ctx  = New-AzApiManagementContext -ResourceGroupName '<apim-rg>' -ServiceName '<apim-name>'
$apis = Get-AzApiManagementApi -Context $ctx
$apiRows = foreach ($a in $apis) {
  $pol = $null
  try { $pol = Get-AzApiManagementPolicy -Context $ctx -ApiId $a.ApiId -ErrorAction Stop } catch {}
  [pscustomobject]@{
    ApiId                = $a.ApiId
    Name                 = $a.Name
    Path                 = '/' + $a.Path
    ServiceUrl           = $a.ServiceUrl
    SubscriptionRequired = $a.SubscriptionRequired
    Protocols            = ($a.Protocols -join ',')
    PolicySetsBackend    = [bool]($pol -match 'set-backend-service')
    PolicyValidatesToken = [bool]($pol -match 'validate-jwt|validate-azure-ad-token')
  }
}
$apiRows | Export-Csv apim-apis.csv -NoTypeInformation

# Named backends (used by set-backend-service backend-id="...")
Get-AzApiManagementBackend -Context $ctx |
  Select-Object BackendId, Url, Protocol |
  Export-Csv apim-backends.csv -NoTypeInformation
```

Operation-level policies can also change the backend; where `PolicySetsBackend` is false but the backend is unclear, open the API in the portal (APIs → the API → All operations → Inbound/Backend policy) and check operation policies too.

### 1.4 The backend register

From `apim-apis.csv` and `apim-backends.csv`, list every **distinct backend host**. This register drives Phase 7.

| # | Backend host | Hosting (App Service / Function / AKS / VM / AVS / on-prem / SaaS) | Owning app team | APIs using it | Has its own WAF? |
|---|---|---|---|---|---|
| 1 | | | | | |

---

## Phase 2 — C1: no route into APIM except through a gateway

### 2.1 APIM network mode

**Portal:** APIM → Deployment + infrastructure → Network (and Locations, for each region).

```kusto
resources
| where type =~ "microsoft.apimanagement/service"
| extend vnetType = tostring(properties.virtualNetworkType),
         publicAccess = tostring(properties.publicNetworkAccess),
         gatewayUrl = tostring(properties.gatewayUrl)
| extend verdict = case(vnetType =~ "Internal", "OK - gateway not reachable from the internet",
                        vnetType =~ "External", "BYPASS RISK - public gateway; check NSG",
                        "BYPASS RISK - no VNet; public gateway")
| project name, location, sku = tostring(sku.name), vnetType, publicAccess, gatewayUrl,
          publicIPs = properties.publicIPAddresses, privateIPs = properties.privateIPAddresses,
          extraRegions = array_length(properties.additionalLocations), verdict
```

| Step | Pass when | Result / evidence |
|---|---|---|
| 2.1.1 | Virtual network type is **Internal** | |
| 2.1.2 | Every additional region (EUS, SEA) has a subnet in an internal VNet | |
| 2.1.3 | If the SKU is a v2 tier (StandardV2 / PremiumV2), networking is checked by hand — the query above does not describe it | |

If 2.1.1 fails, stop and raise it immediately: every API on the service is reachable without a WAF. Nothing later in this runbook can compensate.

### 2.2 APIM subnet NSG

**Portal:** the APIM subnet → Network security group → Inbound security rules (each region).

```kusto
resources
| where type =~ "microsoft.network/networksecuritygroups"
| mv-expand s = properties.subnets
| extend subnetId = tolower(tostring(s.id))
| join kind=inner (
    resources
    | where type =~ "microsoft.apimanagement/service"
    | extend subs = array_concat(pack_array(properties.virtualNetworkConfiguration.subnetResourceId),
                                 properties.additionalLocations)
    | mv-expand x = subs
    | extend subnetId = tolower(coalesce(tostring(x.virtualNetworkConfiguration.subnetResourceId), tostring(x)))
    | where isnotempty(subnetId)
    | project apim = name, subnetId
  ) on subnetId
| mv-expand r = properties.securityRules
| where tostring(r.properties.direction) == "Inbound" and tostring(r.properties.access) == "Allow"
| project apim, nsg = name, rule = tostring(r.name), priority = toint(r.properties.priority),
          source = coalesce(tostring(r.properties.sourceAddressPrefix), tostring(r.properties.sourceAddressPrefixes)),
          ports = coalesce(tostring(r.properties.destinationPortRange), tostring(r.properties.destinationPortRanges))
| order by apim asc, priority asc
```

| Step | Pass when | Result / evidence |
|---|---|---|
| 2.2.1 | Inbound 443 is allowed **only** from the gateway subnets, plus each internal source that is listed and approved in 2.4 | |
| 2.2.2 | Platform rules (ApiManagement on 3443, AzureLoadBalancer) are as Microsoft documents and nothing broader | |
| 2.2.3 | No rule allows `VirtualNetwork`, `*` or `Internet` to 443 without a recorded reason (`VirtualNetwork` includes every peered network and on-prem) | |

### 2.3 Host names and DNS

**Portal:** APIM → Custom domains. Compare with public DNS.

```kusto
resources
| where type =~ "microsoft.apimanagement/service"
| mv-expand h = properties.hostnameConfigurations
| project apim = name, hostType = tostring(h.type), hostName = tostring(h.hostName)
```

From outside the network, for every host name in 0.3 and every APIM host name above:

```bash
nslookup api.munichre.com
nslookup <apim-name>.azure-api.net
nslookup <apim-name>-westeurope-01.regional.azure-api.net
```

| Step | Pass when | Result / evidence |
|---|---|---|
| 2.3.1 | Every public API host name resolves to a **gateway** frontend IP, never to an APIM IP | |
| 2.3.2 | `*.azure-api.net` and the regional names do not resolve publicly, or resolve to a private IP (internal mode registers nothing in public DNS) | |
| 2.3.3 | The developer portal and management host names, if used, are either internal-only or published through a gateway with a WAF policy | |

### 2.4 Private endpoints and other internal routes

**Portal:** APIM → Network → Inbound private endpoint connections.

```kusto
resources
| where type =~ "microsoft.network/privateendpoints"
| extend conns = array_concat(properties.privateLinkServiceConnections,
                              properties.manualPrivateLinkServiceConnections)
| mv-expand c = conns
| extend target = tolower(tostring(c.properties.privateLinkServiceId))
| where target contains "/microsoft.apimanagement/service/"
| project subscriptionId, resourceGroup, privateEndpoint = name,
          apim = tostring(split(target, "/")[-1]), subnet = tostring(properties.subnet.id)
```

Also check, in the portal: APIM → Self-hosted gateways, and APIM → Workspaces (workspace gateways). Each is another way into the same APIs.

| Step | Pass when | Result / evidence |
|---|---|---|
| 2.4.1 | Every private endpoint into APIM is listed below as an approved internal route, with an owner | |
| 2.4.2 | No self-hosted gateway or workspace gateway exists, or each is listed below with its own protection | |

**Approved internal routes into APIM** (these bypass the WAF by design — security must agree each one):

| Route | Source network | Which APIs | Approved by / reference |
|---|---|---|---|
| | | | |

### 2.5 Direct-access tests (from outside)

```bash
curl -sv --max-time 10 https://<apim-name>.azure-api.net/ -o /dev/null
curl -sv --max-time 10 https://<apim-name>-westeurope-01.regional.azure-api.net/ -o /dev/null
# repeat for -eastus-01 and -southeastasia-01 (use the names from 2.3)
```

| Step | Pass when | Result / evidence |
|---|---|---|
| 2.5.1 | Each call fails to resolve or to connect. **Any HTTP status at all is a FAIL** — it means the APIM gateway answered from the internet. | |

---

## Phase 3 — Gateway coverage: every listener is covered

Use `appgw-listeners.csv` from step 1.2. **Portal:** each gateway → Listeners, then Rules.

| Step | Check | Pass when | Result / evidence |
|---|---|---|---|
| 3.1 | Every listener whose rule ends at the APIM pool | Uses the APIM **path map**. A *Basic* rule straight to `apim-address-pool` skips the whitelist and the sinkhole entirely. | |
| 3.2 | HTTP (port 80) listeners | Only redirect to HTTPS. None forwards to APIM. | |
| 3.3 | Listener-level WAF policies | Each one is intended. A listener policy replaces the gateway policy for every request on that listener. (Precedence: path-rule policy > listener policy > gateway policy.) | |
| 3.4 | Every gateway has a WAF policy at gateway level | No gateway with `(none)` in step 1.1 | |
| 3.5 | Every path map's **default** pool | Is `apim-sinkpool` on all 7 gateways | |
| 3.6 | `apim-sinkpool` | Is genuinely empty on all 7 gateways (Gateway → Backend pools) | |
| 3.7 | Catch-all listeners | No listener without a host name (a basic, host-less listener answers for any Host header). If one exists, it must not reach APIM. | |

---

## Phase 4 — Path-to-policy mapping

This is where a shared APIM usually leaks: a backend's API ends up under a weaker policy than anyone intended, or a later rule never applies because an earlier wildcard catches the traffic first.

### 4.1 Shadowed rules

```kusto
resources
| where type =~ "microsoft.network/applicationgateways"
| mv-expand pm = properties.urlPathMaps
| mv-expand with_itemindex = ord pr = pm.properties.pathRules
| mv-expand p = pr.properties.paths
| project gw = name, map = tostring(pm.name), ord, rule = tostring(pr.name), path = tostring(p)
| join kind=inner (
    resources
    | where type =~ "microsoft.network/applicationgateways"
    | mv-expand pm = properties.urlPathMaps
    | mv-expand with_itemindex = ord2 pr = pm.properties.pathRules
    | mv-expand p = pr.properties.paths
    | project gw = name, map = tostring(pm.name), ord2, rule2 = tostring(pr.name), path2 = tostring(p)
  ) on gw, map
| where ord < ord2 and rule != rule2 and path endswith "*"
      and path2 startswith trim_end(@"\*", path)
| project gateway = gw, pathMap = map, winningRule = rule, winningPath = path,
          shadowedRule = rule2, shadowedPath = path2
```

If Resource Graph rejects `with_itemindex`, sort `appgw-path-rules.csv` by `Seq` and look for a wildcard path above a longer path that starts with it.

| Step | Pass when | Result / evidence |
|---|---|---|
| 4.1.1 | No rows, or each row is intended. Known case to settle: `/bdap/*` (whitelist, Prevention) vs `/bdap/prd/azure-openai/*` and `/bdap/prd/azure-anthropic/*` (Detection). Whichever is listed first wins. Test 8.6 proves it. | |

### 4.2 Effective WAF policy for every APIM API

This simulates first-match routing for every API on every gateway and tells you which policy actually protects each backend.

```powershell
$pathRows = Import-Csv appgw-path-rules.csv
$apis     = Import-Csv apim-apis.csv

function Resolve-AppGwPath($rows, [string]$requestPath) {
  foreach ($row in ($rows | Sort-Object { [int]$_.Seq })) {
    if ($requestPath -like $row.Path) { return $row }
  }
  return $null   # no match -> default pool (sinkhole)
}

$effective = foreach ($gwName in ($pathRows.Gateway | Sort-Object -Unique)) {
  $rows = $pathRows | Where-Object Gateway -eq $gwName
  foreach ($a in $apis) {
    $probe = ($a.Path.TrimEnd('/')) + '/probe'
    $hit = Resolve-AppGwPath $rows $probe
    [pscustomobject]@{
      Gateway     = $gwName
      ApiId       = $a.ApiId
      ApiPath     = $a.Path
      Backend     = $a.ServiceUrl
      MatchedRule = if ($hit) { $hit.Rule } else { 'DEFAULT (sinkhole)' }
      Pattern     = if ($hit) { $hit.Path } else { '' }
      Pool        = if ($hit) { $hit.Pool } else { 'apim-sinkpool' }
      WafPolicy   = if ($hit) { $hit.WafPolicy } else { '' }
    }
  }
}
$effective | Export-Csv api-effective-waf.csv -NoTypeInformation
```

Limits of the simulation: PowerShell `-like` is case-insensitive and treats `?` and `[ ]` as wildcards; test 8.7 confirms how the gateway itself treats case and encoding.

| Step | Pass when | Result / evidence |
|---|---|---|
| 4.2.1 | Every API meant to be public maps to a policy in **Prevention**, or its Detection mapping has an exception reference | |
| 4.2.2 | Every API meant to be internal-only maps to the sinkhole on every public gateway | |
| 4.2.3 | No API maps to the APIM pool via a rule nobody can explain | |

### 4.3 Whitelist entries with no API behind them

Paths on the gateway that match no APIM API are dead entries — harmless until someone publishes an API under that prefix and it is instantly public.

```powershell
$apiPaths = (Import-Csv apim-apis.csv).Path
Import-Csv appgw-path-rules.csv |
  Where-Object Pool -ne 'apim-sinkpool' |
  Where-Object { $pat = $_.Path; -not ($apiPaths | Where-Object { ($_.TrimEnd('/') + '/probe') -like $pat }) } |
  Select-Object Gateway, Rule, Path |
  Export-Csv appgw-orphan-paths.csv -NoTypeInformation
```

| Step | Pass when | Result / evidence |
|---|---|---|
| 4.3.1 | Each orphan path is removed, or kept with a reason | |

### 4.4 Consistency across regions and environments

```powershell
$pathRows = Import-Csv appgw-path-rules.csv
$gwNames  = $pathRows.Gateway | Sort-Object -Unique
$pathRows | Group-Object Rule, Path | ForEach-Object {
  $present = $_.Group.Gateway | Sort-Object -Unique
  $o = [ordered]@{ RuleAndPath = $_.Name }
  foreach ($g in $gwNames) { $o[$g] = if ($present -contains $g) { 'Y' } else { '' } }
  [pscustomobject]$o
} | Export-Csv path-presence-matrix.csv -NoTypeInformation
```

| Step | Pass when | Result / evidence |
|---|---|---|
| 4.4.1 | Within one environment, every region has the same rules and paths. Known gap: test SEA is missing `/hsb/digitaldeliveryapi/*` and `/hsb/digital-claims/claim-assignment-main/*`. | |
| 4.4.2 | Differences between environments are intended. Known: `/mremailrelay/*` and `/gdl/*` are Detection in prod but Prevention in test. | |

---

## Phase 5 — Policy strength

A request can pass through a WAF and still not be protected. **Portal:** each WAF policy → Policy settings, Managed rules, Exclusions, Custom rules, Associations.

### 5.1 Mode, attachment and request-body settings

```kusto
resources
| where type =~ "microsoft.network/applicationgatewaywebapplicationfirewallpolicies"
| extend ps = properties.policySettings
| extend attachedTo = array_length(properties.applicationGateways) + array_length(properties.httpListeners)
                      + array_length(properties.pathBasedRules)
| project name, resourceGroup, location,
          state = tostring(ps.state), mode = tostring(ps.mode),
          bodyInspection = tobool(ps.requestBodyCheck), inspectLimitKB = toint(ps.requestBodyInspectLimitInKB),
          enforceBodyLimit = tobool(ps.requestBodyEnforcement), maxBodyKB = toint(ps.maxRequestBodySizeInKb),
          enforceUploadLimit = tobool(ps.fileUploadEnforcement), uploadLimitMB = toint(ps.fileUploadLimitInMb),
          attachedTo, exclusions = array_length(properties.managedRules.exclusions),
          customRules = array_length(properties.customRules),
          ruleSets = properties.managedRules.managedRuleSets
| extend flags = strcat(iff(mode != "Prevention", "DETECTION; ", ""),
                        iff(coalesce(attachedTo, 0) == 0, "NOT ATTACHED; ", ""),
                        iff(bodyInspection == false, "BODY NOT INSPECTED; ", ""),
                        iff(enforceBodyLimit == false, "LARGE BODIES PASS PARTLY UNINSPECTED; ", ""))
| order by name asc
```

| Step | Pass when | Result / evidence |
|---|---|---|
| 5.1.1 | Every attached policy is **Enabled** | |
| 5.1.2 | Every attached policy is in **Prevention**, or has an exception with an expiry date. Known Detection: `waf-mrapim-detection-policy-*`, `waf-bdap-ai-prod-*`, `waf-mremailrelay-prod-*`. | |
| 5.1.3 | Request body inspection is on everywhere | |
| 5.1.4 | Body-size enforcement is on, **or** the inspection limit covers the largest body the APIs accept. Known: inspection 128 KB, enforcement off, upload limit 2,048 MB — the remainder of a larger body reaches APIM uninspected. Step 9.5 shows which paths really need large bodies. | |
| 5.1.5 | Rule sets are DRS 2.2 + Bot Manager 1.1 (+ HTTP DDoS 1.0) on every policy | |
| 5.1.6 | No unattached policy is believed to be protecting something. Known: `waf-ciam-prod-*` is attached to nothing, so `/ciam/*` is covered by the Detection group instead. | |

### 5.2 Managed-rule overrides

```kusto
resources
| where type =~ "microsoft.network/applicationgatewaywebapplicationfirewallpolicies"
| mv-expand rs = properties.managedRules.managedRuleSets
| mv-expand g = rs.ruleGroupOverrides
| mv-expand r = g.rules
| summarize disabled = countif(tostring(r.state) =~ "Disabled"),
            logOnly = countif(tostring(r.action) =~ "Log"),
            overridden = countif(isnotempty(r.ruleId))
         by policy = name, ruleSet = strcat(tostring(rs.ruleSetType), " ", tostring(rs.ruleSetVersion))
| order by overridden desc
```

| Step | Pass when | Result / evidence |
|---|---|---|
| 5.2.1 | Only the Tenable policies have large override counts, and nothing else has a rule disabled without a reason. Known: `waf-ciam-prod` has 920440 off (unattached anyway). | |

### 5.3 Exclusions

**Portal:** policy → Managed rules → Exclusions. Record every exclusion: scope (rule set, group or single rule), match variable, operator, selector.

| Step | Pass when | Result / evidence |
|---|---|---|
| 5.3.1 | Every exclusion is scoped to named rules, not the whole rule set | |
| 5.3.2 | No selector uses *Equals any* or a very short *Starts with* | |
| 5.3.3 | Known: `waf-bdap-ai-prod-*` excludes 8 request-body fields (messages, input, instructions, tools, system…) from 202 rules, while also in Detection. The prompt fields are effectively uninspected. Needs an explicit risk decision. | |
| 5.3.4 | Known: `waf-mremailrelay-prod-*` excludes the XSS group. Confirm the scope and the reason. | |

### 5.4 Custom rules — Allow actions and spoofable conditions

Custom rules run before managed rules, and an **Allow** stops evaluation: one broad Allow switches the managed rule set off for everything it matches.

```kusto
resources
| where type =~ "microsoft.network/applicationgatewaywebapplicationfirewallpolicies"
| mv-expand cr = properties.customRules
| mv-expand mc = cr.matchConditions
| mv-expand mv = mc.matchVariables
| project policy = name, rule = tostring(cr.name), priority = toint(cr.priority),
          action = tostring(cr.action), state = tostring(cr.state),
          variable = tostring(mv.variableName), selector = tostring(mv.selector),
          operator = tostring(mc.operator), negated = tobool(mc.negationConditon),
          valueCount = array_length(mc.matchValues)
| extend check = case(action =~ "Allow", "ALLOW RULE - review",
                      variable =~ "RequestHeaders" and selector has "forwarded", "SPOOFABLE - keyed on a header",
                      "")
| order by policy asc, priority asc
```

| Step | Pass when | Result / evidence |
|---|---|---|
| 5.4.1 | No Allow rule, or each one is narrow, approved and has an expiry | |
| 5.4.2 | No rule that grants access is keyed on a header a caller can set (X-Forwarded-For, User-Agent, a custom header) | |
| 5.4.3 | Rule priorities follow the agreed band (baseline 1–19, app teams 20–100) | |

---

## Phase 6 — The Tenable scan listener

The scan listener forwards to APIM in prod and test with 120 managed rules set to log only and 84 off. Its protection is one custom rule: `BlockOutsideTenableRanges`.

| Step | Check | Pass when | Result / evidence |
|---|---|---|---|
| 6.1 | Which scanners we use | Written answer from the security tooling owner: Tenable **cloud** scanners (shared by all Tenable customers) or our own scanners with our own IPs | |
| 6.2 | The custom rule's match variable (query 5.4) | `RemoteAddr` / socket address, negated IP match, action Block. Not a header. | |
| 6.3 | The IP list | Matches the scanner IPs from 6.1 and nothing wider | |
| 6.4 | Who actually calls the scan host names (query 9.7) | All traffic falls inside our own scan windows | |
| 6.5 | Test 8.10 | A non-scanner IP gets 403 | |

If 6.1 is "cloud scanners", any Tenable customer can point a scan at `api-scan*` and reach prod APIM through an almost-open policy. That is a FAIL even if every other step passes.

---

## Phase 7 — C2: no route to a backend except through APIM

Every backend in the register (1.4) needs its own answer. A backend that is reachable from the internet makes the whole WAF chain optional for that application.

### 7.1 Find the Azure-hosted backends

```kusto
resources
| where type =~ "microsoft.web/sites"
| project name, resourceGroup, kind, defaultHost = tostring(properties.defaultHostName),
          hostNames = properties.hostNames,
          publicNetworkAccess = tostring(properties.publicNetworkAccess),
          privateEndpoints = array_length(properties.privateEndpointConnections)
```

Match `defaultHost` / `hostNames` against the backend register.

### 7.2 Per backend

| Hosting | Where to check (portal) | Pass when |
|---|---|---|
| App Service / Functions | App → Networking → Public network access; Access restrictions (main site **and** advanced tool / scm site); Private endpoints | Public access disabled with a private endpoint, **or** access restricted to the APIM subnet (or `ApiManagement` service tag **plus** a check of the APIM instance) |
| AKS / Container Apps | Ingress controller service type; NSG on the node or environment subnet | Internal load balancer / internal environment only |
| VM / VMSS / AVS | NSG, NSX-T, perimeter firewall | 443 allowed only from the APIM subnets |
| On-prem | Perimeter firewall | Reachable only over ExpressRoute / VPN from the APIM subnets |
| SaaS / third party | Vendor's IP allowlist or mutual TLS | Accepts only our APIM egress IPs or a client certificate APIM holds |

Direct test from outside, for every backend host:

```bash
curl -sv --max-time 10 https://<backend-host>/ -o /dev/null
```

| # | Backend host | Network restriction found | Direct test result | PASS / FAIL / EXCEPTION | Evidence |
|---|---|---|---|---|---|
| 1 | | | | | |

### 7.3 "Detection — already have WAF": verify the claim

The prod rule `detection-already-have-waf` puts 13 paths in Detection on the basis that their backends have a WAF of their own. That is only true if **APIM's call to the backend** passes through that WAF.

| Step | Pass when | Result / evidence |
|---|---|---|
| 7.3.1 | For each of the 13 paths, the API's backend URL (1.3) resolves to a WAF front end (Application Gateway, Front Door) — not to the app directly | |
| 7.3.2 | That WAF is in **Prevention**, with the managed rule set, and its policy is not itself relaxed | |
| 7.3.3 | The backend behind that WAF accepts traffic only from it (7.2) | |

Any of the 13 that fails 7.3 has no blocking WAF anywhere on its path.

---

## Phase 8 — Live tests (black box)

Run from outside the network (Cloud Shell is fine). Run against **test first**; prod only with security's agreement and a SOC heads-up. Use the probe strings below — they are standard test patterns that trigger the managed rules without harming anything.

```bash
XSS='q=%3Cscript%3Ealert(1)%3C%2Fscript%3E'
SQLI="id=1%27%20or%20%271%27%3D%271"
code() { curl -s -o /dev/null -w "%{http_code}\n" --max-time 15 "$@"; }
```

| # | Test | Command (adjust host and paths) | Pass when | Result |
|---|---|---|---|---|
| 8.1 | Prevention path blocks | `code "https://<host>/<prevention-path>/probe?$XSS"` | 403 | |
| 8.2 | Prevention path, clean request | `code "https://<host>/<prevention-path>/probe"` | Not 403 (proves 8.1 was the WAF, not the API) | |
| 8.3 | Detection path is only logging | `code "https://<host>/<detection-path>/probe?$XSS"` | Not 403, and a `Detected` row in query 9.4 — confirms the documented mode | |
| 8.4 | Unlisted path sinkholes | `code "https://<host>/not-a-real-api/probe"` | 502 | |
| 8.5 | HTTP is not forwarded | `code "http://<host>/<prevention-path>/probe"` | 301/302 to HTTPS, or refused | |
| 8.6 | Overlap precedence | `code "https://<host>/bdap/prd/azure-openai/probe?$XSS"` | Record it: **403 = `/bdap/*` Prevention wins; anything else = the Detection rule wins**. Then decide which is intended. | |
| 8.7 | Path variants do not escape the mapping | For one Prevention path and one sinkholed prefix, send each variant with `?$XSS`: upper case (`/BDAP/...`), double slash (`//bdap/...`), encoded slash (`/bdap%2Fprd/...`), dot segment (`/x/../bdap/...`), parameter (`/bdap;a=1/...`) | Every variant is either 403 or 502. **A variant that reaches APIM with anything other than 403 means it slipped to a weaker rule or past the whitelist.** Check which policy logged it (query 9.4, `PolicyScopeName`). | |
| 8.8 | Large-body gap — control | `{ printf 'q=%%3Cscript%%3Ealert(1)%%3C%%2Fscript%%3E'; } > small.txt; code -X POST -H "Content-Type: application/x-www-form-urlencoded" --data-binary @small.txt "https://<host>/<prevention-path>/probe"` | 403 | |
| 8.9 | Large-body gap — padded | `{ printf 'pad='; head -c 133000 /dev/zero \| tr '\0' 'a'; printf '&q=%%3Cscript%%3Ealert(1)%%3C%%2Fscript%%3E'; } > padded.txt; code -X POST -H "Content-Type: application/x-www-form-urlencoded" --data-binary @padded.txt "https://<host>/<prevention-path>/probe"` | 403 or 413. **Anything else confirms the payload beyond 128 KB was not inspected.** | |
| 8.10 | Scan listener refuses others | `code "https://api-scan-test.munichre.com/<path>/probe"` | 403 | |
| 8.11 | Unknown Host header | `code -H "Host: not-ours.example.com" "https://<gateway-public-ip>/<prevention-path>/probe" -k` | No route to APIM (404/502/connection closed). A normal API answer means a catch-all listener (3.7). | |
| 8.12 | APIM direct | Phase 2.5 | No HTTP answer | |
| 8.13 | Backends direct | Phase 7.2 | Blocked | |

---

## Phase 9 — Traffic evidence (Log Analytics)

Configuration tells you what should happen; logs tell you what did. Run each for at least 7 days of data.

### 9.1 Bypass detector — the core test for C1

Behind a gateway, APIM logs the **gateway instance** as the caller. Any other caller address reached APIM another way.

```kusto
let appGwSubnets = dynamic(["10.0.0.0/24", "10.1.0.0/24"]);   // <-- all gateway subnets from 0.3
ApiManagementGatewayLogs
| where TimeGenerated > ago(7d)
| extend viaAppGw = ipv4_is_in_any_range(CallerIpAddress, appGwSubnets),
         host = tostring(parse_url(Url).Host)
| where not(viaAppGw)
| summarize requests = count(), firstSeen = min(TimeGenerated), lastSeen = max(TimeGenerated),
            apis = make_set(ApiId, 20), sampleUrl = take_any(Url)
         by Region, host, CallerIpAddress
| order by requests desc
```

| Step | Pass when | Result / evidence |
|---|---|---|
| 9.1.1 | No rows, or every caller address belongs to an approved internal route in 2.4 | |

### 9.2 Host names reaching APIM

```kusto
let appGwSubnets = dynamic(["10.0.0.0/24", "10.1.0.0/24"]);
ApiManagementGatewayLogs
| where TimeGenerated > ago(7d)
| extend host = tostring(parse_url(Url).Host),
         viaAppGw = ipv4_is_in_any_range(CallerIpAddress, appGwSubnets)
| summarize requests = count() by Region, host, viaAppGw
| order by Region asc, requests desc
```

| Step | Pass when | Result / evidence |
|---|---|---|
| 9.2.1 | No `*.azure-api.net` traffic from outside the gateway subnets | |

### 9.3 Reconciliation — APIM served vs gateways forwarded

```kusto
let apim = ApiManagementGatewayLogs
    | where TimeGenerated > ago(1d)
    | summarize apimRequests = count() by hour = bin(TimeGenerated, 1h);
let agw = AGWAccessLogs
    | where TimeGenerated > ago(1d) and BackendPoolName == "apim-address-pool"
    | summarize agwForwarded = count() by hour = bin(TimeGenerated, 1h);
apim
| join kind=fullouter agw on hour
| project hour = coalesce(hour, hour1), apimRequests, agwForwarded,
          gap = coalesce(apimRequests, 0) - coalesce(agwForwarded, 0)
| order by hour asc
```

| Step | Pass when | Result / evidence |
|---|---|---|
| 9.3.1 | No sustained positive gap (APIM serving more than the gateways sent). Small differences from retries are normal; the approved internal routes explain the rest. | |

### 9.4 What the Detection policies let through

`949110` is the anomaly-score total: each row counted is a request Prevention would have blocked.

```kusto
AGWFirewallLogs
| where TimeGenerated > ago(30d)
| where Action == "Detected" and RuleId == "949110"
| extend policy = tostring(split(PolicyId, "/")[-1]),
         pathPrefix = strcat("/", tostring(split(RequestUri, "/")[1]), "/")
| summarize wouldHaveBlocked = count(), clients = dcount(ClientIp)
         by policy, PolicyScope, PolicyScopeName, pathPrefix
| order by wouldHaveBlocked desc
```

| Step | Pass when | Result / evidence |
|---|---|---|
| 9.4.1 | Recorded per path: this is the evidence for moving each Detection path to Prevention, or for its exception | |

### 9.5 Bodies larger than the inspection limit

```kusto
AGWAccessLogs
| where TimeGenerated > ago(30d) and HttpMethod in ("POST", "PUT", "PATCH")
| where ReceivedBytes > 128 * 1024
| extend pathPrefix = strcat("/", tostring(split(RequestUri, "/")[1]), "/")
| summarize requests = count(), p95KB = percentile(ReceivedBytes, 95) / 1024,
            maxKB = max(ReceivedBytes) / 1024
         by Host, pathPrefix
| order by requests desc
```

| Step | Pass when | Result / evidence |
|---|---|---|
| 9.5.1 | The list of paths that legitimately need large bodies is agreed; every other path can have size enforcement switched on | |

### 9.6 Sinkhole hits

```kusto
AGWAccessLogs
| where TimeGenerated > ago(7d) and BackendPoolName == "apim-sinkpool"
| extend pathPrefix = strcat("/", tostring(split(RequestUri, "/")[1]), "/")
| summarize requests = count(), clients = dcount(ClientIp) by Host, pathPrefix
| order by requests desc
```

| Step | Pass when | Result / evidence |
|---|---|---|
| 9.6.1 | No legitimate API prefix among the top sinkhole hits (that would be a missing whitelist entry, like test SEA) | |

### 9.7 Scan listener callers

```kusto
AGWAccessLogs
| where TimeGenerated > ago(30d) and Host startswith "api-scan"
| summarize requests = count(), distinctUris = dcount(RequestUri),
            statuses = make_set(HttpStatus, 10)
         by day = bin(TimeGenerated, 1d), ClientIp, Host
| order by day desc, requests desc
```

| Step | Pass when | Result / evidence |
|---|---|---|
| 9.7.1 | All successful (non-403) traffic falls in our own scan windows | |

---

## Phase 10 — Keeping it true

| Step | Check | Pass when | Result / evidence |
|---|---|---|---|
| 10.1 | Infrastructure as code (open item #62) | Gateways, path maps and WAF policies are in Terraform; a plan shows no drift from what this runbook verified | |
| 10.2 | Bypass alert | Query 9.1 runs as a scheduled log alert (for example every hour, alert when any row is returned) | |
| 10.3 | Azure Policy | APIM must use an internal VNet; WAF policies in Prevention; no Allow custom rules without exemption — assigned at the management group | |
| 10.4 | Change trigger | Adding an API to APIM requires adding (or deliberately not adding) its path on all 7 gateways, and re-running step 4.2 | |
| 10.5 | Re-run cadence | This runbook re-run quarterly and after any gateway or APIM network change | |

---

## 11. Sign-off

| Claim | Status (PASS / FAIL / PASS WITH EXCEPTIONS) | Steps relied on | Open findings | Signed by / date |
|---|---|---|---|---|
| **C1** No route into APIM except through a gateway | | 2.1–2.5, 3.1–3.7, 9.1–9.3 | | |
| **C2** No route to a backend except through APIM | | 7.1–7.3 | | |
| **C3** Every gateway request is blocked-capable, without gaps | | 4.1–4.4, 5.1–5.4, 6.1–6.5, 8.1–8.11 | | |

"All requests go through the WAF" may be stated only when C1 and C2 pass. "All requests are protected by the WAF" additionally needs C3.

---

## 12. Findings register

Pre-filled from the overview report of 11 Dec 2026. Each still needs confirming by the step shown.

| ID | Finding | Confirm in | Severity (proposed) | Owner | Exception ref | Status |
|---|---|---|---|---|---|---|
| F1 | The overview assumes the more specific path wins. Application Gateway uses the **first listed** path. Which policy covers the bdap AI paths depends on rule order. | 4.1, 8.6 | High | | | Open |
| F2 | Body inspection 128 KB with size enforcement off and a 2,048 MB upload limit: the rest of a larger body reaches APIM uninspected, on every policy including Prevention. | 5.1.4, 8.9, 9.5 | High | | | Open |
| F3 | 13 prod paths in Detection on the basis that the backends "already have WAF" — not yet verified. | 7.3 | High | | | Open |
| F4 | bdap AI: Detection plus 8 body fields excluded from 202 rules. | 5.3.3 | High | | | Open |
| F5 | Scan listener forwards to prod APIM with 204 rules relaxed; protection rests on one IP rule; Tenable cloud scanners are shared across Tenable customers. | 6.1–6.5 | High (if cloud scanners) | | | Open |
| F6 | `waf-ciam-prod-*` attached to nothing; `/ciam/*` is in Detection. | 5.1.6 | Medium | | | Open |
| F7 | `/mremailrelay/*` and `/gdl/*` Detection in prod but Prevention in test. | 4.4.2 | Medium | | | Open |
| F8 | Test SEA missing two paths present in WE and EUS. | 4.4.1 | Low | | | Open |
| F9 | None of the WAF and path configuration is in Terraform (#62); a pipeline apply would revert it. | 10.1 | Medium | | | Open |
| F10 | APIM network mode, NSG and private endpoints not yet verified. | 2.1–2.4 | Unknown until checked | | | Open |
| F11 | Backends not yet verified as unreachable directly. | 7.2 | Unknown until checked | | | Open |

---

## 13. Recommended fixes, in priority order

1. **Close every direct route first (C1, C2).** APIM internal in all regions; APIM subnet NSG allows 443 only from the gateway subnets; each private endpoint approved or removed; each backend accepts traffic only from APIM.
2. **Turn query 9.1 into an alert.** It is the one control that proves C1 continuously.
3. **Fix path order (F1).** Specific paths above wildcards; re-run 4.1, 4.2 and test 8.6.
4. **Close the large-body gap (F2).** Raise the inspection limit to 2 MB and switch size enforcement on; give the paths from 9.5 that genuinely need large uploads their own policy.
5. **End Detection by date (F3, F4, F6, F7).** Use 9.4 to tune each path, then Prevention. Replace broad exclusions with single-rule exclusions. Attach the CIAM policy or delete it.
6. **Narrow the scan listener (F5).** Own scanner IPs, or listener enabled only during scan windows, or scan through the normal listener.
7. **Codify (F9).** Terraform for gateways, path maps and policies; Azure Policy to hold the line.

---

## Appendix — evidence checklist

Save each export with the step number in the file name (for example `2.1_apim-network.png`, `4.2_api-effective-waf.csv`).

- [ ] 0.2 diagnostic settings screenshots (APIM, 7 gateways)
- [ ] 1.1 `appgw-path-rules.csv` · 1.2 `appgw-listeners.csv` · 1.3 `apim-apis.csv`, `apim-backends.csv` · 1.4 backend register
- [ ] 2.1–2.4 query exports and portal screenshots · 2.5 curl output
- [ ] 3.x listener and rule screenshots
- [ ] 4.1 shadowed rules · 4.2 `api-effective-waf.csv` · 4.3 `appgw-orphan-paths.csv` · 4.4 `path-presence-matrix.csv`
- [ ] 5.x query exports, exclusion screenshots
- [ ] 6.1 written answer on scanner type
- [ ] 7.2 per-backend table · 7.3 backend WAF verification
- [ ] 8.x test results table with timestamps
- [ ] 9.x query exports (7 or 30 days)
- [ ] 11 sign-off
