import json, csv, math, collections
base='/home/hatch/workspace/metis/finish/bounty-max-coverage-2026-12-30'
out=f'{base}/cycles/widening'
raw={p['handle']:p for p in json.load(open(f'{base}/dataset/hackerone_data_raw.json'))}
norm={p['handle']:p for p in json.load(open(f'{base}/dataset/hackerone_programs.json'))}
silver=collections.Counter()
for line in open('/home/hatch/workspace/metis/finish/hackerone-disclosed-corpus-2026-12-30/dataset/silver_normalised.jsonl'):
    d=json.loads(line); h=d.get('programme_handle') or ''
    if h: silver[h]+=1

# handle, surface_assets (distinct public-code assets/repos), asset summary, evidence (asset_type, identifier, quote), miss pattern, caveats
R=[
 ("bitwarden",12,"github.com/bitwarden/{clients,server,ios,android,directory-connector,key-connector,mcp-server,sdk-sm,sdk-go,self-host,helm-charts,splunk,sm-action,terraform-provider-bitwarden-secrets,sm-ansible,sm-kubernetes}",
  "GitHub repo URLs appear only in asset instruction text ('Source: https://github.com/bitwarden/...') on OTHER / URL / app-store assets; no asset is typed SOURCE_CODE, so the type-keyed filter saw nothing.",
  "Programme-level offers_bounties=false in the directory snapshot (VDP terms) despite the full OSS estate being in scope; every asset is eligible_for_bounty=false."),
 ("mongodb",8,"Open-source drivers (DOWNLOADABLE_EXECUTABLES 'Drivers': C, C++, Go, JVM, Node.js/TS, PHP, Python, Ruby, Rust, libmongocrypt); MongoDB Server [Core]; github.com/evergreen-ci/evergreen; github.com/mongodb-js/mongodb-mcp-server; 'MongoDB Owned GitHub Repositories' (github.com/mongodb org)",
  "All code assets are typed OTHER / DOWNLOADABLE_EXECUTABLES; GitHub URLs live in identifiers/instructions of those assets, not in SOURCE_CODE assets.",
  "'MongoDB Owned GitHub Repositories' asset: only github.com/mongodb org repos are bounty-eligible; other MongoDB-owned orgs in scope but not bounty-eligible. Drivers/Server are [Non-Core]/[Core] as quoted."),
 ("stripe",6,"github.com/stripe/munkisrv; 'Stripe SDKs' incl. Stripe Agent Toolkit source github.com/stripe/ai; 'Stripe Retained Developer Tools' (link-cli, purl, mpp-rb, mpp-java, mpp-rs); 'Stripe-supported Connectors' (Adobe Commerce/Magento connector, stripe-commercetools-*-app, stripe-sfcc-b2c-connector); Metronome SDKs via WILDCARD asset instruction",
  "Code assets are typed OTHER; the filter required SOURCE_CODE type. Sample-app GitHub links in other assets' instructions are demos and were NOT counted — only the named maintained packages above.",
  "Munkisrv: severity judged on impact to Stripe's internal use only (asset instruction). SDKs: bounty eligibility restricted to supported main branches / latest published releases (asset instruction)."),
 ("files",8,"Files.com SDKs (github.com/Files-com/files-sdk-{go,javascript,python,ruby,java,php,dotnet}) and Files.com MCP — asset 'Files.com SDKs and MCP' (OTHER, eligible_for_bounty=true); SDK repos verified public via Files.com docs/GitHub org (browser search 2026-12-30)",
  "Single OTHER asset naming SDKs+MCP; no SOURCE_CODE asset and no GitHub URL anywhere in the structured scope — the repo link exists only in Files.com's external developer docs.",
  "Scope evidence names the SDKs/MCP but not the repo URLs; repo URLs verified externally, flagged in the record."),
 ("semtech",9,"github.com/Lora-net/{usp,usp_zephyr,sx1302_hal,sx1302_spi_usb_bridge,LoRa_Basics_ModemE,one_channel_hub,lora_gateway,packet_forwarder,gateway_2g4_hal}",
  "The nine repos are listed inside the instruction text of one DOWNLOADABLE_EXECUTABLES asset ('Any LoRa Software product'); no SOURCE_CODE asset exists.",
  "VDP (offers_bounties=false); repos are firmware/gateway code — cycles are local-code only, hardware findings out of scope of this lane."),
 ("paypal",2,"'Braintree SDK' and 'PayPal SDK' assets (OTHER, eligible_for_bounty=true). SDK code is public: github.com/braintree/* (braintree-web, braintree_java, braintree_ios, braintree_android, .NET/Python/Ruby/PHP libraries) and github.com/paypal/* (paypal-sdk-client et al.) — verified via browser search 2026-12-30",
  "SDK assets are typed OTHER with empty instructions; the filter keyed on SOURCE_CODE type and on GitHub URLs, neither present.",
  "Asset instructions are empty — which exact SDK repos PayPal considers in scope is not enumerated in the structured scope; repo identification is external and flagged unverified."),
 ("elastic",1,"GitHub Actions workflows (.github/workflows) across the github.com/elastic org — asset 'Software Supply Chain' (OTHER, eligible_for_bounty=true)",
  "The code surface is named only in an OTHER asset's instruction text; no SOURCE_CODE asset.",
  "Narrow surface: supply-chain scope only (workflows, dependency confusion with proof requirements) — NOT Elastic product code generally."),
 ("gocd",1,"GoCD server itself: the sole asset 'GoCD (https://www.gocd.org/download)' (DOWNLOADABLE_EXECUTABLES) is the Apache-2.0 open-source product; main repo github.com/gocd/gocd verified via browser search 2026-12-30",
  "OSS product carried as a downloadable-binary asset type; the filter treated DOWNLOADABLE_EXECUTABLES as binary-only.",
  "VDP (offers_bounties=false). Silver-corpus disclosed count 14 — real attention exists despite vulntel absence."),
 ("torproject",1,"Tor Browser — asset 'Tor Browser' (OTHER, eligible_for_bounty=true); instruction gives the source: https://gitlab.torproject.org/tpo/applications/tor-browser",
  "Single OTHER asset; the GitLab source URL is in the instruction text only.",
  "Highest local-corpus attention of any re-entry (53 silver disclosed) — vulntel-basis competition 0 badly understates competition here; coordinator should rerank with the local count."),
 ("notion",1,"'Github Repositories or other public artifacts owned by makenotion' (OTHER, eligible_for_bounty=true) — the makenotion GitHub org (public repos of the makenotion org, e.g. its official API client libraries)",
  "GitHub-org scope carried as a free-text OTHER asset name; no URL and no SOURCE_CODE type for the filter to key on.",
  "Which makenotion repos are public vs private is not enumerated in scope; public subset only is attackable."),
 ("pingidentity",1,"github.com/pingidentity/bug-bounty-server-profiles — asset 'Ping Identity Docker Images' (OTHER, eligible_for_bounty=true): 'Only assets available here are in scope: https://github.com/pingidentity/bug-bounty-server-profiles/'",
  "GitHub URL appears only in an OTHER asset's instruction text.",
  "Thin surface: the repo holds Docker server-profile definitions for Ping products, not the products' own source; expect config/profile-class findings only."),
 ("3cx",1,"3CX Live Chat WordPress plugin — asset (OTHER, eligible_for_bounty=true) links https://wordpress.org/plugins/wp-live-chat-support/ ; WordPress plugin code is public (wordpress.org plugin SVN/GitHub mirrors)",
  "Public code is a WordPress.org plugin referenced by an OTHER asset; no SOURCE_CODE type, no GitHub URL.",
  "Plugin scope note in the asset: a 3CX installation is required to run it; code reading/local WP harness is still immediately possible."),
 ("epicgames",1,"EOS C# SDK — asset (DOWNLOADABLE_EXECUTABLES, eligible_for_bounty=true) linking the Epic dev-portal SDK download",
  "SDK carried as DOWNLOADABLE_EXECUTABLES in the bounty programme; the sibling epicgames-vdp programme (already a candidate) carries 'EOS SDK' as SOURCE_CODE — same surface, two programmes, two types.",
  "OVERLAP: surface duplicates the existing epicgames-vdp candidate's EOS SDK. Merge, do not double-queue; this handle is the bounty-paying one."),
 ("formassembly",1,"FormAssembly WordPress plugin — the asset identifier itself is https://wordpress.org/plugins/formassembly-web-forms/ (OTHER); plugin code is public via the wordpress.org plugin repository",
  "Asset typed OTHER; identifier is a wordpress.org URL, not a GitHub URL and not SOURCE_CODE type.",
  "Silver-corpus disclosed count 6 — some attention exists despite vulntel absence."),
 ("bose_vdp",1,"Asset named 'Bose Source Code' (OTHER, eligible_for_bounty=false, no instruction text)",
  "A source-code asset in substance, typed OTHER with a free-text name; the type-keyed filter missed it.",
  "WEAKEST re-entry: no instruction, no repo named — which Bose code is public/in scope is unverified. Coordinator should confirm scope with the programme before any cycle."),
 ("finnair_vdp",1,"Asset named 'GitHub (FinnairOyj)' (OTHER, eligible_for_bounty=false) — the FinnairOyj GitHub org's public repos",
  "GitHub-org scope carried as a free-text OTHER asset name; no URL for the filter to key on (compare Databricks, which passed only because its org appeared as a URL asset).",
  "VDP; which FinnairOyj repos are public is not enumerated in scope."),
 ("hyland_software",2,"Assets 'Alfresco' and 'Nuxeo' (OTHER, eligible_for_bounty=false). Both are Hyland's open-source products: Alfresco source at github.com/Alfresco (LGPL, Community edition) and Nuxeo at github.com/nuxeo (Apache-2.0) — verified via browser search 2026-12-30 (Hyland's own FOSDEM/Hyland Community material)",
  "OSS products named as plain OTHER product assets; no SOURCE_CODE type and no repo URL in scope.",
  "VDP. Scope does not distinguish Alfresco Community (open) from Enterprise (closed) components — public repos are the attackable subset."),
]

def find_asset(p, needle):
    for a in p['targets']['in_scope']:
        if needle.lower() in (a['asset_identifier'] or '').lower(): return a
    return None

records=[]
for handle, surface, asset_summary, miss, caveat in R:
    p=raw[handle]; n=norm[handle]
    resp=p.get('response_efficiency_percentage')
    resp_filled = resp is None
    resp_val = 50 if resp_filled else resp
    bounty=bool(p['offers_bounties'])
    comp=0.0  # vulntel basis: no excluded programme except shopify/vercel appears in vulntel disclosed set
    score=round(0.45*(1-comp)+0.25*(resp_val/100)+0.20*(min(surface,6)/6)+0.10*(1 if bounty else 0),4)
    local=silver.get(handle,0)
    vpoor = (not bounty) and local==0 and not n.get('last_scope_addition_vulntel')
    # evidence quotes: pull verbatim from raw assets matching keywords
    ev=[]
    for a in p['targets']['in_scope']:
        txt=((a['asset_identifier'] or '')+' '+(a.get('instruction') or '')).lower()
        if any(k in txt for k in ['github','gitlab.torproject','source:','sdk','source code','gocd','alfresco','nuxeo','wordpress.org/plugins','munkisrv','drivers','tor browser']):
            ev.append({'asset_type':a['asset_type'],'asset_identifier':a['asset_identifier'],
                       'eligible_for_bounty':a.get('eligible_for_bounty'),
                       'instruction_excerpt':(a.get('instruction') or '')[:400]})
    records.append({
      'handle':handle,'name':p['name'],'url':p['url'],'offers_bounties':bounty,
      'disclosed_reports':0,'disclosed_known':False,'disclosed_unverified':True,
      'disclosed_reports_local_corpus':local,
      'disclosed_local_source':'hackerone-disclosed-corpus-2026-12-30 silver_normalised.jsonl count (different feed from vulntel; supplementary, not used in initial_score)',
      'competition':comp,'response_efficiency_pct':resp_val,'response_neutral_filled':resp_filled,
      'surface_assets':surface,'initial_score':score,'saturation':comp,
      'validation_poor':vpoor,'last_scope_addition':n.get('last_scope_addition_vulntel'),
      'source_code_assets':'','github_assets':'',
      'widening_public_code_assets':asset_summary,
      'in_scope_count':len(p['targets']['in_scope']),
      'asset_types':sorted(set(a['asset_type'] for a in p['targets']['in_scope'])),
      'scope_evidence':ev[:14],'miss_pattern':miss,'caveats':caveat,
      'lane':'widening','suppression_allowed':False})
records.sort(key=lambda r:-r['initial_score'])
json.dump(records, open(f'{out}/reentries.json','w'), indent=1)
print('reentries:',len(records))
for r in records: print(f"{r['initial_score']:.4f} {r['handle']:18s} bounty={r['offers_bounties']} resp={r['response_efficiency_pct']} surf={r['surface_assets']} silver={r['disclosed_reports_local_corpus']} vpoor={r['validation_poor']}")

# ---- stays-excluded ----
reentry={r['handle'] for r in records}
overrides={
 'shopify':'RESERVED-EXCLUDED: Leo hard exclusion — stays excluded regardless of scope (has SOURCE_CODE https://github.com/Shopify/*)',
 'vercel':'RESERVED: owned by the Next.js/Turborepo retry lane (coordination, not a filter fail)',
 'sorare':'Live API only — instructions link only the github.com/sorare/api documentation/examples repo, not product code',
 'singlestore':'Proprietary downloadable server/operator images only — the one GitHub link is a dev-image packaging repo, not product source',
 'r3':'Generic catch-all scope ("everything in scope") — no public code asset named in scope (Corda OSS not named)',
 'crypto':'Smart-contract token addresses on block explorers only — no public repo or verified-source asset named in scope',
 'ripio':'Smart-contract addresses on block explorers only — no public repo or verified-source asset named in scope',
 'yuga_labs':'Smart-contract addresses + Discord assets only — no public repo named in scope',
 '1win_com':'Smart-contract (Solana) account links only — no public repo named in scope',
 'allegion':'Proprietary downloadable binaries / hardware only (incl. a closed Interflex Reader SDK binary) — no public code',
 'anthropic-model-safety':'AI models only — no code surface',
 'common_codes':'Test wallet apps (Play/TestFlight) + sandbox APIs only — no public repo named in scope',
 'abb':'Live-service URLs only — includes a self-hosted GitLab instance (gitlab.au.abb.com), which is a live target, not public code',
 'dib-vdp':'Live-service hosts/IPs only — includes third-party self-hosted GitLab/Bitbucket instances (live targets, not public code)',
 'john-deere':'Live-service URLs only — includes self-hosted GitLab instances (live targets, not public code)',
 'cbre':'Live-service URLs only — includes a third-party GitLab host and an SDK subdomain (live API, not code)',
 'clarivate':'Live-service URLs only — bitbucket.fr / github.fr are live hosts, not public repos in scope',
 'exness':'Live-service only — GitHub mentioned only re: searching leaked secrets on external services',
 'expediagroup':'Live-service only — GitHub mentioned only re: leaked-token reporting on external services',
 'playstation':'Live-service wildcard only — policy text redirects open-source library issues to upstream supporters',
 'alohi':'Live API + hosted SDK docs pages only — no public repo named in scope',
 'faraday_inc':'Cloud storage buckets / BigQuery only — "sdk" appears only in a bucket name',
 'koho':'Mobile apps only — "SDK keys" in policy text are a false-positive class, not a code asset',
 'fiserv':'Live QA/staging API hosts only (sdk-api subdomains are live services)',
 'picsart':'Live demo API host only (sdk subdomain is a live service)',
 'unico_idtech':'Live liveness-test endpoints/SDK hosts only — no public code',
 'xiaomi':'Mobile APKs / MIUI binaries / hardware only — an "sdk" package name is a binary app id, not source',
 'whoop_bug_bounty':'Hardware straps + live API only',
 'mtn_group':'Live-service URLs only — "contract" hit is a hostname substring',
}
rows=[]
counts=collections.Counter()
for h,p in [(hh,raw[hh]) for hh in json.load(open(f'{base}/dataset/hackerone_programs.json')) and [r['handle'] for r in csv.DictReader(open(f'{base}/dataset/excluded_programs.csv'))]]:
    if h in reentry: continue
    if h in overrides: reason=overrides[h]
    else:
        types=set(a['asset_type'] for a in p['targets']['in_scope'])
        if types & {'SMART_CONTRACT'}: reason='Smart-contract addresses only — no public repo named in scope'
        elif 'HARDWARE' in types and not (types & {'URL','WILDCARD','OTHER'}): reason='Hardware only'
        elif types <= {'DOWNLOADABLE_EXECUTABLES','OTHER'}: reason='Proprietary downloadable binaries / desktop apps only — no public code'
        elif 'DOWNLOADABLE_EXECUTABLES' in types: reason='Live service + proprietary downloadable binaries only — no public code named in scope'
        elif types & {'APPLE_STORE_APP_ID','GOOGLE_PLAY_APP_ID','OTHER_APK','OTHER_IPA','TESTFLIGHT','WINDOWS_APP_STORE_APP_ID'} and not (types & {'URL','WILDCARD','API','OTHER'}): reason='Mobile app binaries only'
        elif 'AI_MODEL' in types and len(types)<=2: reason='AI model only — no code surface'
        elif types & {'APPLE_STORE_APP_ID','GOOGLE_PLAY_APP_ID','OTHER_APK'}: reason='Live service + mobile app binaries only — no public code named in scope'
        else: reason='Live-service only (URLs/wildcards/APIs/IPs) — no public code named in scope'
    rows.append({'handle':h,'name':p['name'],'reason':reason})
    key=reason.split(' — ')[0].split(' (')[0]
    counts[key]+=1
with open(f'{out}/stays-excluded.csv','w',newline='') as f:
    w=csv.DictWriter(f,fieldnames=['handle','name','reason']); w.writeheader(); w.writerows(sorted(rows,key=lambda r:r['handle']))
print('stays:',len(rows)); print(counts)
with open(f'{out}/ledger.jsonl','w') as f:
    for r in records:
        f.write(json.dumps({'lane':'widening','event':'reentry_queued','handle':r['handle'],'initial_score':r['initial_score'],'suppression_allowed':False,'note':'Re-entry from widening scan of excluded programmes; no cycle run by this lane; submission remains Leo human gate.'})+'\n')
    f.write(json.dumps({'lane':'widening','event':'scan_complete','programmes_scanned':363,'reentries':len(records),'stays_excluded':len(rows)-2,'reserved_or_hard_excluded':2,'suppression_allowed':False,'note':'363 = first-filter exclusions in excluded_programs.csv excluding shopify (Leo hard rule) and vercel (retry lane), which are listed separately in stays-excluded.csv.'})+'\n')
print('ledger written')
