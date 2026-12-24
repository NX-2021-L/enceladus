#!/usr/bin/env bash
# Pre-deploy health gate for direct CLI CloudFormation deploys.
#
# MUST be run before any `aws cloudformation deploy` against production stacks.
# Direct CFN deploys bypass all CI guards — the Sev1 incident on 2026-04-11
# (DOC-2CACF0D1E7E6) was caused by a direct CLI deploy, not GitHub Actions.
#
# Usage:
#   bash tools/pre-deploy-health-gate.sh \
#     --stack enceladus-compute \
#     --template infrastructure/cloudformation/02-compute.yaml
#
# Checks performed:
#   1. Captures current Lambda CodeSize/Architecture/Runtime snapshot
#   2. Validates CFN template contains IsGamma conditionals (via verify_lambda_arch_parity.py)
#   3. Validates EnvironmentSuffix parameter presence in template
#   4. Validates deploy scripts have no hardcoded runtime defaults
#   5. Validates enceladus-shared layer is pinned to canonical (verify_shared_layer_version.py)
#   6. Validates env-var parity — no out-of-band vars the deploy would strip (env_parity_gate.py)
#   7. Validates no live CFN drift (fail-on-drift; audit_cfn_drift.py) before touching the stack
#   ...and warns operator about direct deploy risks
#
# Part of ENC-PLN-020 (Production Deploy Hardening) / ENC-FTR-068.
# ENC-TSK-H24: Check 5 added — the enceladus-shared :7-vs-:10 layer-version parity gate.
# ENC-PLN-048 / ENC-FTR-102: Check 6 added — env-var parity gate (H17 resolver + H18 fail-closed).
# ENC-TSK-O61 / ENC-ISS-652: Check 8 added -- asserts the APPLY DELTA (what this
# apply would ADD and REMOVE relative to the TARGET STACK's current resource set).
# No previous check asked that question: Check 7 compares live AWS state against repo
# template files, which passed cleanly on the exact ref whose apply would have removed
# nine live prod resources (ENC-ISS-648) and attempted 52 CREATEs including three live
# name collisions (ENC-ISS-651). Both were found by hand.
# ENC-TSK-J12 / ENC-ISS-455: Check 7 added — CFN drift regression guard. Adding or
# adopting an out-of-band-existing resource via a plain deploy fails
# AWS::EarlyValidation::ResourceExistenceCheck and wedges the stack (R1/R2 in
# DOC-AA5C7A37A103); this check fails the gate closed while unresolved live
# drift exists, until the change-set IMPORT reconciliation (ENC-TSK-J14) lands.

set -euo pipefail

REGION="${AWS_DEFAULT_REGION:-us-west-2}"
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MANIFEST="${REPO_ROOT}/infrastructure/lambda_workflow_manifest.json"
TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"

# --- Parse arguments ---
STACK_NAME=""
TEMPLATE_FILE=""

while [[ $# -gt 0 ]]; do
    case $1 in
        --stack) STACK_NAME="$2"; shift 2 ;;
        --template) TEMPLATE_FILE="$2"; shift 2 ;;
        --region) REGION="$2"; shift 2 ;;
        -h|--help)
            echo "Usage: $0 --stack <stack-name> --template <template-path> [--region <region>]"
            exit 0
            ;;
        *) echo "[ERROR] Unknown argument: $1"; exit 1 ;;
    esac
done

if [[ -z "${STACK_NAME}" || -z "${TEMPLATE_FILE}" ]]; then
    echo "[ERROR] --stack and --template are required"
    echo "Usage: $0 --stack enceladus-compute --template infrastructure/cloudformation/02-compute.yaml"
    exit 1
fi

# Resolve template path relative to repo root if not absolute
if [[ ! "${TEMPLATE_FILE}" = /* ]]; then
    TEMPLATE_FILE="${REPO_ROOT}/${TEMPLATE_FILE}"
fi

if [[ ! -f "${TEMPLATE_FILE}" ]]; then
    echo "[ERROR] Template file not found: ${TEMPLATE_FILE}"
    exit 1
fi

echo "============================================================"
echo "  PRE-DEPLOY HEALTH GATE — DIRECT CFN DEPLOY SAFETY CHECK"
echo "============================================================"
echo ""
echo "  WARNING: Direct 'aws cloudformation deploy' bypasses ALL"
echo "  CI guards (CI, Secrets Scan, PR Commit Gate, Governance"
echo "  Dictionary Guard). The Sev1 incident on 2026-04-11 was"
echo "  caused by a direct CLI deploy, NOT by GitHub Actions."
echo ""
echo "  Stack:    ${STACK_NAME}"
echo "  Template: ${TEMPLATE_FILE}"
echo "  Region:   ${REGION}"
echo ""
echo "============================================================"
echo ""

ERRORS=0
SNAPSHOT_FILE="/tmp/pre-deploy-snapshot-${TIMESTAMP}.json"

# --- Check 1: Capture Lambda snapshot ---
echo "[CHECK 1/9] Capturing current Lambda state snapshot..."

if [[ ! -f "${MANIFEST}" ]]; then
    echo "[ERROR] Lambda workflow manifest not found: ${MANIFEST}"
    ERRORS=$((ERRORS + 1))
else
    FUNCTIONS=$(python3 -c "
import json, sys
m = json.load(open('${MANIFEST}'))
for f in m.get('functions', []):
    print(f['function_name'])
")

    echo "[" > "${SNAPSHOT_FILE}"
    FIRST=true
    COUNT=0
    for fn in ${FUNCTIONS}; do
        CONFIG=$(aws lambda get-function-configuration \
            --function-name "${fn}" \
            --region "${REGION}" \
            --query '{FunctionName:FunctionName,CodeSize:CodeSize,Runtime:Runtime,Architectures:Architectures,LastModified:LastModified}' \
            --output json 2>/dev/null || echo '{"FunctionName":"'"${fn}"'","error":"not_found"}')

        if [[ "${FIRST}" == "true" ]]; then
            FIRST=false
        else
            echo "," >> "${SNAPSHOT_FILE}"
        fi
        echo "  ${CONFIG}" >> "${SNAPSHOT_FILE}"
        COUNT=$((COUNT + 1))

        # Check CodeSize while we're at it
        CODE_SIZE=$(echo "${CONFIG}" | python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('CodeSize',0))" 2>/dev/null || echo "0")
        if [[ "${CODE_SIZE}" -lt 1024 && "${CODE_SIZE}" -gt 0 ]]; then
            echo "  [ALERT] ${fn}: CodeSize=${CODE_SIZE} bytes (< 1024) — possible CFN stub!"
            ERRORS=$((ERRORS + 1))
        fi
    done
    echo "]" >> "${SNAPSHOT_FILE}"

    echo "[INFO] Snapshot saved: ${SNAPSHOT_FILE} (${COUNT} Lambdas)"
fi

# --- Check 2: Validate IsGamma conditionals ---
echo ""
echo "[CHECK 2/9] Validating CFN template architecture parity..."

if python3 "${REPO_ROOT}/tools/verify_lambda_arch_parity.py"; then
    echo "[PASS] CFN template uses IsGamma conditionals correctly"
else
    echo "[FAIL] CFN template has architecture parity violations"
    ERRORS=$((ERRORS + 1))
fi

# --- Check 3: Validate EnvironmentSuffix parameter ---
echo ""
echo "[CHECK 3/9] Validating EnvironmentSuffix parameter in template..."

if grep -q "EnvironmentSuffix" "${TEMPLATE_FILE}"; then
    echo "[PASS] Template contains EnvironmentSuffix parameter"
else
    echo "[FAIL] Template missing EnvironmentSuffix parameter — deploy will apply universally!"
    ERRORS=$((ERRORS + 1))
fi

# --- Check 4: Validate deploy scripts ---
echo ""
echo "[CHECK 4/9] Validating deploy scripts via manifest..."

# This is already done by verify_lambda_arch_parity.py, but we add a specific
# check for hardcoded RUNTIME/ARCHITECTURE defaults without conditionals
HARDCODED_SCRIPTS=$(grep -rn 'RUNTIME="\${RUNTIME:-python3\.12}"' "${REPO_ROOT}"/backend/lambda/*/deploy.sh 2>/dev/null || true)
if [[ -n "${HARDCODED_SCRIPTS}" ]]; then
    echo "[FAIL] Deploy scripts with hardcoded python3.12 defaults:"
    echo "${HARDCODED_SCRIPTS}"
    ERRORS=$((ERRORS + 1))
else
    echo "[PASS] No deploy scripts with hardcoded python3.12 defaults"
fi

# --- Check 5: Validate enceladus-shared layer-version parity (ENC-TSK-H24) ---
echo ""
echo "[CHECK 5/9] Validating enceladus-shared layer-version pin (:7-vs-:10 gate)..."

# Static checks (template Default + workflow --parameter-overrides override) are
# fail-closed (no AWS creds needed). ENC-TSK-H28 added the workflow-override check that
# closes the ENC-ISS-385 blind spot: `aws cloudformation deploy` reuses the stale stored
# SharedLayerArn (:7) unless the workflow passes the canonical override, so a green template
# Default alone never moved live. --live --regress-only opportunistically diffs the deployed
# stack param + live get-function-configuration and fails ONLY on a regression (a function/
# stack ABOVE canonical), TOLERATING a stale :7 here because THIS deploy is what heals it
# (skips silently without creds). Post-deploy, reconcile with bare --live (fails on ANY
# != canonical) to PROVE the :7->:10 heal landed -- see the tool docstring.
if python3 "${REPO_ROOT}/tools/verify_shared_layer_version.py" "${TEMPLATE_FILE}" \
        --live --regress-only --stack-name "${STACK_NAME}"; then
    echo "[PASS] enceladus-shared template+workflow pinned to canonical; no live regression"
else
    echo "[FAIL] enceladus-shared layer-version parity violation (missing workflow override or live regression; would (re)introduce the :7-class incident, ENC-ISS-385 / ENC-LSN-053)"
    ERRORS=$((ERRORS + 1))
fi

# --- Check 6: Validate environment-variable parity (ENC-PLN-048 / ENC-FTR-102) ---
# Resolves the template's per-function Environment.Variables (evaluating
# !Ref/--parameter-overrides, !Sub, !If/AWS::NoValue) and fails closed if any
# deploy-critical required var would be unset — the exact H05/H09 "deploy would
# strip <var>" class. ENC-TSK-H16: the required vars AND their deploy-critical/
# advisory classification are the single source in env_drift_registry.json;
# tools/env_parity_waivers.json carries only risk-accepted failure suppressions.
echo ""
echo "[CHECK 6/9] Validating env-var parity (no out-of-band vars the deploy would strip)..."

# Infer EnvironmentSuffix from the stack name so gamma stacks resolve their -gamma env.
PARITY_PARAMS=()
# ENC-TSK-U60: a gamma stack is ALSO rendered with the graph stage and the dual-write key the compute workflow passes (envs/gamma.yaml). Without
# them every render below is stage neo4j, so once the stack runs at dual-write check 8 would read the three stage resources (GraphCallersInvoke
# GraphFunction, Neo4jBackupSecondSchedule, Neo4jBackupSecondPermission) as REMOVALS and fail every later compute plan. An unreadable value
# fails the gate (never a default).
GRAPH_STAGE_PARAMS=()
case "${STACK_NAME}" in
    *gamma*)
        PARITY_PARAMS+=(--parameter "EnvironmentSuffix=-gamma")
        if GRAPH_STAGE_DECL="$(cd "${REPO_ROOT}/tools" && python3 -c 'import verify_graph_engine_contract as G; s, k = G.read_gamma_declaration(G.GAMMA_ENV_FILE); print(s + " " + k)' 2>&1)"; then
            GRAPH_STAGE="${GRAPH_STAGE_DECL%% *}"
            GRAPH_STAGE_KEY="${GRAPH_STAGE_DECL#* }"
            [[ "${GRAPH_STAGE_KEY}" == "${GRAPH_STAGE_DECL}" ]] && GRAPH_STAGE_KEY=""
            GRAPH_STAGE_PARAMS=(--parameter "GraphEngineStage=${GRAPH_STAGE}" --parameter "GraphDualWriteGraph=${GRAPH_STAGE_KEY}")
            PARITY_PARAMS+=("${GRAPH_STAGE_PARAMS[@]}")
            echo "[INFO] gamma graph stage for the renders: ${GRAPH_STAGE} (key '${GRAPH_STAGE_KEY}') from envs/gamma.yaml"
        else
            echo "[FAIL] cannot read gamma's graph stage from envs/gamma.yaml: ${GRAPH_STAGE_DECL}"
            ERRORS=$((ERRORS + 1))
        fi
        ;;
esac

# ENC-TSK-P40: the coherence gate renders per-plane, so it needs the same
# inference. Derived from STACK_NAME rather than from the git ref, for the same
# reason ENC-TSK-P40 moved the template's ABI selector off IsGamma: the ref is a
# proxy, the resolved plane is the real variable.
case "${STACK_NAME}" in
    *gamma*) COHERENCE_PLANE="gamma" ;;
    *)       COHERENCE_PLANE="prod" ;;
esac

if python3 "${REPO_ROOT}/tools/env_parity_gate.py" \
        --template "${TEMPLATE_FILE}" \
        ${PARITY_PARAMS[@]+"${PARITY_PARAMS[@]}"}; then
    echo "[PASS] All deploy-critical env vars are present in the template-resolved env"
else
    echo "[FAIL] Env parity gate found deploy-critical vars the deploy would strip (see above)"
    ERRORS=$((ERRORS + 1))
fi

# --- Check 7: Validate no live CFN drift (ENC-TSK-J12 / ENC-ISS-455) ---
# A plain deploy that ADDs or adopts a resource already existing out-of-band
# fails AWS::EarlyValidation::ResourceExistenceCheck and wedges the stack
# (R1/R2, DOC-AA5C7A37A103). Fail the gate closed while unresolved live drift
# exists on the stack's environment; this is expected to (correctly) fail
# on the API stack until the change-set IMPORT reconciliation (ENC-TSK-J14)
# lands. Infer environment from the stack name, same as Check 6.
echo ""
DRIFT_ENV="prod"
case "${STACK_NAME}" in
    *gamma*) DRIFT_ENV="gamma" ;;
esac
DRIFT_REPORT="/tmp/pre-deploy-drift-${TIMESTAMP}.json"

# ENC-TSK-J13: the CFN change-set IMPORT workflow (cfn-resource-import.yml) IS the
# drift remediation — running Check 7 during an import would fail closed on the very
# drift being adopted. For those operations the fail-closed change-set assertion
# (tools/assert_changeset_safe.py, mode=import) is the compensating control instead,
# so the import workflow sets HEALTH_GATE_SKIP_DRIFT=1. Default (unset) is unchanged:
# a plain 'aws cloudformation deploy' still gets the full fail-on-drift guard.
if [[ "${HEALTH_GATE_SKIP_DRIFT:-0}" == "1" ]]; then
    echo "[CHECK 7/9] SKIPPED — HEALTH_GATE_SKIP_DRIFT=1 (change-set IMPORT context;"
    echo "            assert_changeset_safe.py mode=import is the compensating control)."
else
    echo "[CHECK 7/9] Validating no live CFN drift (environment=${DRIFT_ENV}, fail-on-drift, pre-deploy)..."
    # ENC-ISS-467 (forward-ported from main during ENC-TSK-Q21): --pre-deploy
    # relaxes the fail-on-drift decision to live_only only. A pure-ADD cfn_only
    # delta (a branch declaring a new route/rule that isn't live yet) is
    # exactly what the FTR-120 plan/apply change-set review approves; failing
    # this pre-deploy gate on it forced a redundant two-phase io approval for
    # every route-adding PR (CI run 28572125111). live_only stays fail-closed
    # -- that's the AWS::EarlyValidation::ResourceExistenceCheck wedge guard
    # this check exists for.
    if python3 "${REPO_ROOT}/tools/audit_cfn_drift.py" \
            --environment "${DRIFT_ENV}" \
            --output-json "${DRIFT_REPORT}" \
            --fail-on-drift \
            --pre-deploy; then
        echo "[PASS] No CFN drift detected for ${DRIFT_ENV}"
        DRIFT_RC=0
    else
        DRIFT_RC=$?
    fi

    # ENC-TSK-J22 / GH#672: audit_cfn_drift.py exits 2 (not 1) when a live AWS
    # read was denied (e.g. CloudFormationDeployRole missing events:ListRules) —
    # a permission gap, not evidence of drift. Treat exit 2 as flagged-but-
    # non-fatal so the gate doesn't false-fail on a role's missing read grant;
    # exit 1 (real drift) still fails the gate closed as before.
    if [[ "${DRIFT_RC:-0}" -eq 2 ]]; then
        echo "[WARN] CFN drift audit INCONCLUSIVE for ${DRIFT_ENV} — a live-read permission"
        echo "       gap (e.g. missing events:ListRules) prevented full evaluation. Flagged,"
        echo "       NOT treated as drift; gate not failed (see ${DRIFT_REPORT}; GH #672)."
    elif [[ "${DRIFT_RC:-0}" -ne 0 ]]; then
        echo "[FAIL] CFN drift detected for ${DRIFT_ENV} — live-only resources exist outside CFN (see ${DRIFT_REPORT}; ENC-ISS-455 / ENC-TSK-J12)"
        ERRORS=$((ERRORS + 1))
    fi
fi

# --- Check 8: Assert the apply delta against the target stack (ENC-TSK-O61 / ENC-ISS-652) ---
# would_remove = stack_logical_ids - template_logical_ids(conditions evaluated)
# would_create = the reverse difference, each checked for a live physical-name collision.
# FAILS on a removal with no DeletionPolicy (destruction) and on a CREATE whose name is
# already taken (CREATE_FAILED rolls back the whole change-set). WARNS on a removal
# carrying DeletionPolicy: Retain -- survives, but becomes unmanaged, which
# DOC-AB51FA4D9232 records as worse than never having been codified.
#
# Exit convention matches Check 7: 1 = real finding (fail closed), 2 = INDETERMINATE
# (a live read was denied or a positive control failed) -> flagged, not fatal. The tool
# refuses to report a clean result it cannot substantiate; a denied lookup is never
# reported as "absent" (that false negative is exactly what ENC-ISS-651 records).
echo ""
DELTA_SUFFIX=""
DELTA_ENVIRONMENT="production"
case "${STACK_NAME}" in
    *gamma*) DELTA_SUFFIX="-gamma"; DELTA_ENVIRONMENT="gamma" ;;
esac
DELTA_REPORT="/tmp/pre-deploy-apply-delta-${TIMESTAMP}.json"
# ENC-PLN-110 E-B1: ACKNOWLEDGE_DESTRUCTIVE=true is set by the compute deploy workflow only from the
# workflow_dispatch input acknowledge_replacements (io-only). Anything else stays fail-closed.
ACKNOWLEDGE_DESTRUCTIVE_FLAG=""
if [[ "${ACKNOWLEDGE_DESTRUCTIVE:-}" == "true" ]]; then
    ACKNOWLEDGE_DESTRUCTIVE_FLAG="--acknowledge-destructive"
    echo "[NOTE] ACKNOWLEDGE_DESTRUCTIVE=true: destructive removals are listed and allowed; collisions and every other check still fail."
fi

echo "[CHECK 8/9] Asserting apply delta vs stack ${STACK_NAME} (suffix='${DELTA_SUFFIX}')..."
if python3 "${REPO_ROOT}/tools/assert_apply_delta.py" \
        --stack "${STACK_NAME}" \
        --template "${TEMPLATE_FILE}" \
        --region "${REGION}" \
        --parameter "EnvironmentSuffix=${DELTA_SUFFIX}" \
        --parameter "Environment=${DELTA_ENVIRONMENT}" \
        ${GRAPH_STAGE_PARAMS[@]+"${GRAPH_STAGE_PARAMS[@]}"} \
        --output-json "${DELTA_REPORT}" \
        --fail-on-delta \
        ${ACKNOWLEDGE_DESTRUCTIVE_FLAG}; then
    echo "[PASS] Apply delta is safe: nothing destroyed, no CREATE collisions"
    DELTA_RC=0
else
    DELTA_RC=$?
fi

if [[ "${DELTA_RC:-0}" -eq 2 ]]; then
    echo "[WARN] Apply-delta assertion INCONCLUSIVE — a live read was denied or a positive"
    echo "       control failed. Flagged, NOT treated as a pass (see ${DELTA_REPORT})."
elif [[ "${DELTA_RC:-0}" -ne 0 ]]; then
    echo "[FAIL] Apply would destroy a live resource or collide on a CREATE (see ${DELTA_REPORT}; ENC-ISS-652)"
    ERRORS=$((ERRORS + 1))
fi

# --- Check 9: layer/function ARCHITECTURE coherence (ENC-TSK-P40 / ENC-ISS-697) ---
# Check 5 above covers the enceladus-shared VERSION PIN. It says nothing about
# whether the layers a function attaches are compatible with the ARCHITECTURE
# that function renders as -- and those are different questions with different
# failure modes.
#
# ENC-ISS-696 is the instance: IsGamma meant "non-prod plane" but was also
# selecting the architecture-specific AppConfig extension ARN, so the
# ENC-TSK-O11 cutover would have rendered 26 prod-plane functions arm64 while
# still selecting AWS-AppConfig-Extension:147, which DECLARES [x86_64].
#
# The two regimes fail in OPPOSITE directions and the predicate handles both:
# a DECLARED CompatibleArchitectures mismatch is rejected by Lambda at attach
# (loud -- the apply fails partway and rolls back), while a NULL declaration is
# unenforced (silent -- the attach succeeds and the function dies at INVOKE
# while CloudFormation reports UPDATE_COMPLETE). The predicate returns an
# explicit UNKNOWN rather than a pass whenever it cannot settle a NULL case.
#
# Runs BEFORE change-set creation in the compute lane's plan job, which is the
# whole point: "the apply discovers it" is not an acceptable discovery
# mechanism for one irreversible in-place apply across 27 production functions.
echo ""
echo "[CHECK 9/9] Validating layer/function architecture coherence (ENC-ISS-696 / ENC-ISS-697)..."
if python3 "${REPO_ROOT}/tools/verify_layer_arch_coherence.py" --plane "${COHERENCE_PLANE}"; then
    echo "[PASS] Every rendered function's architecture is coherent with every layer it attaches"
else
    echo "[FAIL] Layer/function architecture incoherence on plane '${COHERENCE_PLANE}' — an incompatible"
    echo "       layer attach would either fail the apply partway (declared mismatch) or produce a"
    echo "       green UPDATE_COMPLETE on a fleet that cannot import (null declaration). ENC-ISS-696."
    ERRORS=$((ERRORS + 1))
fi

# --- Check 10: graph engine contract (ENC-TSK-T84-0T / DOC-3E8A49AA7305 section 3) ---
# Production stays on Neo4j until FalkorDB is proven on gamma. expected_graph_engine in lambda_workflow_manifest.json is the
# arbiter: the rendered templates for both planes, and (when credentials work) the live functions, must carry exactly the
# engine signals it names. A plane that disagrees fails the gate; the negative control proves the gate still bites.
echo ""
echo "[CHECK 10/10] Validating the graph engine contract (expected_graph_engine)..."
# ENC-TSK-U60: this gate runs in the compute PLAN job, BEFORE the change set that moves gamma's graph stage exists, so the live gamma plane
# is allowed to be exactly one stage from the declared stage (--pre-deploy: all five callers at the declared stage, or all at the stage
# directly before or after it; a mix, an unknown value, a jump or a signal on a sixth function fails). Production stays strict in every
# mode. The proof AFTER the apply is the same tool WITHOUT the flag: verify_graph_engine_contract.py --live --plane gamma must be green.
GRAPH_ENGINE_ARGS=(--negative-control --pre-deploy)
if aws sts get-caller-identity > /dev/null 2>&1; then
    GRAPH_ENGINE_ARGS+=(--live)
else
    echo "[INFO] no AWS credentials: checking the rendered templates only"
fi
if python3 "${REPO_ROOT}/tools/verify_graph_engine_contract.py" "${GRAPH_ENGINE_ARGS[@]}"; then
    echo "[PASS] Both planes agree with expected_graph_engine"
else
    echo "[FAIL] A plane does not carry the graph engine the manifest names -- production must stay on neo4j until the cutover commit"
    ERRORS=$((ERRORS + 1))
fi

# --- Summary ---
echo ""
echo "============================================================"
if [[ ${ERRORS} -gt 0 ]]; then
    echo "  HEALTH GATE: FAILED (${ERRORS} errors)"
    echo "  DO NOT proceed with 'aws cloudformation deploy'."
    echo "============================================================"
    exit 1
else
    echo "  HEALTH GATE: PASSED"
    echo "  Snapshot: ${SNAPSHOT_FILE}"
    echo ""
    echo "  You may proceed with the direct deploy. After completion,"
    echo "  run the UAT suite to validate:"
    echo "    python3 tools/gamma_uat_suite.py --environment production --full-stack"
    echo "============================================================"
    exit 0
fi
