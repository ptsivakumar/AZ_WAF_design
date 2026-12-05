---
tags: [runbook, validation, resource-graph]
status: verified-structure
updated: 2026-12-05
---

# Azure WAF – subscription validation

Answers three questions for every subscription:

1. How many Front Doors and App Gateways are there?
2. Does each one carry the baseline WAF?
3. Is anything exposed to the internet **without** going through App Gateway or Front Door?

**Access:** Reader. Nothing is created or changed.

## How to run

Portal → **Resource Graph Explorer** → scope picker (top left) → **all subscriptions** → paste a query → **Run query**.

- With the scope set to all subscriptions, you get one table with a subscription column. No need to run one subscription at a time.
- For a single subscription, add `| where subscriptionId == '<id>'` as the second line.
- Results are sorted so **1 FAIL** rows come first, then **2 CHECK**, then **3 PASS / OK**.

---

## 1 · How many Front Doors and App Gateways, per subscription

```kusto
resources
| where type =~ 'microsoft.network/applicationgateways'
   or type =~ 'microsoft.network/frontdoors'
   or (type =~ 'microsoft.cdn/profiles' and tostring(sku.name) endswith 'AzureFrontDoor')
| extend kind = case(type =~ 'microsoft.network/applicationgateways', strcat('App Gateway ', tostring(properties.sku.tier)),
                     type =~ 'microsoft.network/frontdoors', 'Front Door (classic)',
                     strcat('Front Door ', tostring(sku.name)))
| summarize total = count() by subscriptionId, kind
| join kind=leftouter (resourcecontainers
    | where type =~ 'microsoft.resources/subscriptions'
    | project subscriptionId, subscription = name) on subscriptionId
| project subscription, kind, total
| order by subscription asc, kind asc
```

**Fails the baseline straight away:** App Gateway `Standard_v2` · Front Door `Standard_AzureFrontDoor` · Front Door (classic) – classic retires 31 March 2027.

---

## 2a · Does each App Gateway have the baseline WAF?

One row per listener, so per-environment listener policies are checked individually.

```kusto
resources
| where type =~ 'microsoft.network/applicationgateways'
| extend tier = tostring(properties.sku.tier),
         gwPolicy = tolower(tostring(properties.firewallPolicy.id)),
         legacyWaf = isnotnull(properties.webApplicationFirewallConfiguration)
| mv-expand listener = properties.httpListeners
| extend listenerName = tostring(listener.name),
         lPolicy = tolower(tostring(listener.properties.firewallPolicy.id))
| extend policyId = iff(isempty(lPolicy), gwPolicy, lPolicy)
| project subscriptionId, gateway = name, tier, legacyWaf, listenerName, policyId
| join kind=leftouter (
    resources
    | where type =~ 'microsoft.network/applicationgatewaywebapplicationfirewallpolicies'
    | mv-expand rs = properties.managedRules.managedRuleSets
    | summarize ruleSets = make_set(strcat(tostring(rs.ruleSetType), ' ', tostring(rs.ruleSetVersion)))
        by policyId = tolower(id), policyName = name,
           mode = tostring(properties.policySettings.mode),
           state = tostring(properties.policySettings.state)
  ) on policyId
| extend rs = tostring(ruleSets)
| extend result = case(
    tier != 'WAF_v2',                             '1 FAIL - not WAF_v2',
    isempty(policyName) and legacyWaf,            '1 FAIL - legacy WAF config',
    isempty(policyName),                          '1 FAIL - no WAF policy',
    mode != 'Prevention',                         '1 FAIL - not Prevention',
    state != 'Enabled',                           '1 FAIL - policy disabled',
    rs !contains 'Microsoft_DefaultRuleSet 2.2',  '2 CHECK - not DRS 2.2',
    rs !contains 'Microsoft_BotManagerRuleSet 1.1','2 CHECK - Bot Manager not 1.1',
    '3 PASS')
| project subscriptionId, gateway, tier, listenerName, policyName, mode, state, ruleSets, result
| order by result asc, gateway asc
```

## 2b · Does each Front Door have the baseline WAF?

```kusto
resources
| where type =~ 'microsoft.cdn/profiles' and tostring(sku.name) endswith 'AzureFrontDoor'
| project subscriptionId, profile = name, tier = tostring(sku.name), profileId = tolower(id)
| join kind=leftouter (
    resources
    | where type =~ 'microsoft.network/frontdoorwebapplicationfirewallpolicies'
    | mv-expand link = properties.securityPolicyLinks
    | extend profileId = tostring(split(tolower(tostring(link.id)), '/securitypolicies/')[0])
    | mv-expand rs = properties.managedRules.managedRuleSets
    | summarize ruleSets = make_set(strcat(tostring(rs.ruleSetType), ' ', tostring(rs.ruleSetVersion)))
        by profileId, policyName = name,
           mode = tostring(properties.policySettings.mode),
           state = tostring(properties.policySettings.enabledState)
  ) on profileId
| extend rs = tostring(ruleSets)
| extend result = case(
    tier != 'Premium_AzureFrontDoor',          '1 FAIL - not Premium',
    isempty(policyName),                       '1 FAIL - no WAF policy linked',
    mode != 'Prevention',                      '1 FAIL - not Prevention',
    state != 'Enabled',                        '1 FAIL - policy disabled',
    rs !contains 'DefaultRuleSet 2.1',         '2 CHECK - not DRS 2.1',
    rs !contains 'BotManagerRuleSet 1.1',      '2 CHECK - Bot Manager not 1.1',
    '3 PASS')
| project subscriptionId, profile, tier, policyName, mode, state, ruleSets, result
| order by result asc
```

> **CHECK, not FAIL:** an already-tuned policy that is not yet on the baseline rule set – for example CRS 3.2 – shows as CHECK. During the crisis it stays as it is.

---

## 3a · App Services and Function Apps reachable without the gateway

```kusto
resources
| where type =~ 'microsoft.web/sites'
| extend host = tolower(tostring(properties.defaultHostName)),
         pna = tostring(properties.publicNetworkAccess),
         ipDefault = tostring(properties.siteConfig.ipSecurityRestrictionsDefaultAction)
| join kind=leftouter (
    resources
    | where type =~ 'microsoft.network/applicationgateways'
    | mv-expand pool = properties.backendAddressPools
    | mv-expand addr = pool.properties.backendAddresses
    | extend host = tolower(tostring(addr.fqdn))
    | where isnotempty(host)
    | summarize gateways = make_set(name) by host
  ) on host
| extend behindAppGw = coalesce(array_length(gateways), 0) > 0
| extend result = case(
    pna =~ 'Disabled',     '3 OK - public access off',
    isempty(ipDefault),    '2 CHECK - restrictions not visible here, verify in portal',
    ipDefault =~ 'Deny',   '2 CHECK - restricted; confirm only the gateway is allowed',
    behindAppGw,           '1 FAIL - behind App Gateway but directly reachable',
    '1 FAIL - public, not behind App Gateway')
| project subscriptionId, name, kind, host, behindAppGw, gateways, result
| order by result asc, name asc
```

## 3b · Container Apps with public ingress

```kusto
resources
| where type =~ 'microsoft.app/containerapps'
| extend external = tostring(properties.configuration.ingress.external),
         fqdn = tostring(properties.configuration.ingress.fqdn),
         ipRules = tostring(properties.configuration.ingress.ipSecurityRestrictions)
| where external =~ 'true'
| project subscriptionId, name, fqdn, ipRules
```

## 3c · Public IPs not attached to a gateway

Catches VMs and load balancers the other queries miss.

```kusto
resources
| where type =~ 'microsoft.network/publicipaddresses'
| extend attachedTo = tostring(properties.ipConfiguration.id)
| where attachedTo !has '/applicationGateways/'
    and attachedTo !has '/bastionHosts/'
    and attachedTo !has '/natGateways/'
| project subscriptionId, name, ip = tostring(properties.ipAddress), attachedTo
```

---

## Limits – read before reporting numbers

1. **App Service access restrictions are often not indexed by Resource Graph.** That is why 3a has a *CHECK – not visible* result. Blank means **unknown, not safe**. Verify in the portal (App Service → Networking → Access restrictions, both the main site and the advanced tool site) or test the URL.
2. **Front Door origins are not visible to these queries.** An app behind Front Door shows as *not behind App Gateway* in 3a – cross-check against the Front Door's origin list.
3. **Front Door domain coverage:** 2b confirms a WAF policy is linked to the profile, not that it covers every domain. Use step B2 of the verification guide.
4. **The only proof is a request.** Open the app's own URL and its `.scm.` URL directly – expect **403**.

---

## Record per subscription

| Subscription | App GW | Front Door | 2a FAIL | 2b FAIL | 3a FAIL | 3a CHECK | 3b | 3c | Checked by | Date | Actions |
|---|---|---|---|---|---|---|---|---|---|---|---|
| | | | | | | | | | | | |

---

Related: [[Resource-Graph-for-WAF]] · `Exposure-Validation-Queries.md` (fuller set, in Claude outputs) · *Azure WAF – Verification guide* · *Exposing an application safely*
