#!/usr/bin/env bash
# M60: the Entra + storage setup for the WorkloadIdentityFederation live demo
# (the workflow_dispatch run of .github/workflows/workload-identity-demo.yml).
#   create   - one app registration credprox-m60-wif-demo with a service principal
#              and ONE federated identity credential — issuer
#              https://token.actions.githubusercontent.com, subject
#              repo:GravLabs/cred-prox:environment:workload-identity-demo, audience
#              api://AzureADTokenExchange. NO secret is minted: the runner's OIDC
#              token is the credential, which is the whole point of the sample.
#              Plus the minimal data-plane grant: Storage Blob Data Reader on the
#              storage account the demo lists (storage blob list needs no directory
#              permission — that is why the demo targets it).
#   destroy  - deletes the app (its SP and federated credential go with it) and the
#              role assignment, read-back proves ZERO of each, and removes the
#              storage account ONLY if this run created it and it holds no
#              containers — a run never deletes storage it did not mint.
#   --dry-run- prints the plan; touches nothing.
#
# Subject form, stated and why: the environment form
# repo:<owner>/<repo>:environment:<name>, not the ref form. The runner stamps the
# environment the job actually ran under and the environment can gate approvals and
# limit who can run it; a bare ref subject is whatever branch triggered the run,
# which a pushed branch — in a fork-less repo still any write access — could steer.
# The workflow must therefore declare 'environment: workload-identity-demo' (the
# battery's WorkloadIdentityDemoWorkflowTests pin it) — the subject and this file
# must name the same environment.
#
# Only a seat's LEAD runs create/destroy against the real tenant; read verbs are
# fine anywhere. Required environment: WIF_STORAGE_ACCOUNT (globally unique name,
# you own it) and WIF_RESOURCE_GROUP for create.
#
# Scratch: $CREDPROX_M60_WIF_SCRATCH (default /tmp/credprox-m60-wif), mode 700;
# app-id.txt / storage-account.txt / created-account.txt (mode 600) are the run's
# handoff and its proof of what it may destroy.
set -u -o pipefail

APP_NAME="credprox-m60-wif-demo"
FIC_NAME="credprox-m60-wif-gha"
ISSUER="https://token.actions.githubusercontent.com"
SUBJECT="repo:GravLabs/cred-prox:environment:workload-identity-demo"
AUDIENCE="api://AzureADTokenExchange"
SCRATCH="${CREDPROX_M60_WIF_SCRATCH:-/tmp/credprox-m60-wif}"

die() { echo "ERROR: $*" >&2; exit 1; }

require_signed_in() {
    command -v az >/dev/null 2>&1 || die "az CLI not on PATH (the live run needs the owner's az login)"
    az account get-access-token >/dev/null 2>&1 || die "no active az login (run: az login)"
}

verb="${1:-}"

case "$verb" in
    --dry-run)
        require_signed_in
        echo "DRY-RUN live-workload-identity.sh create would run, in order:"
        echo "  az ad app create --display-name $APP_NAME (NO secret: the runner's OIDC token is the credential)"
        echo "  az ad sp create --id <app id> (service principals are not auto-provisioned)"
        echo "  az ad app federated-credential create --name $FIC_NAME --parameters {issuer: $ISSUER, subject: $SUBJECT, audiences: [$AUDIENCE]}"
        echo "  az storage account show --name \$WIF_STORAGE_ACCOUNT, or create it (Standard_LRS) when absent, marking created-account.txt"
        echo "  az role assignment create --role 'Storage Blob Data Reader' --scope <storage account id> (the only grant; no directory permission anywhere)"
        echo "  read-backs: federated credential list shows exactly issuer+subject+audience; role assignment count 1 on the account; handoff app-id.txt + storage-account.txt at mode 600"
        echo "DRY-RUN destroy would run:"
        echo "  az ad app delete --id <recorded app id> — never by display name (SP + federated credential go with it); read-back app count by display name is 0"
        echo "  a failed read-back keeps the scratch handoff (created-account.txt gates storage removal) so the retry can finish; success removes it"
        echo "  az role assignment delete on the recorded account scope; read-back assignment count 0"
        echo "  storage account deleted ONLY when this run created it (created-account.txt) AND it holds zero containers; otherwise left, named on stderr"
        ;;
    create)
        require_signed_in
        [ -n "${WIF_STORAGE_ACCOUNT:-}" ] || die "WIF_STORAGE_ACCOUNT must name the (globally unique) storage account"
        [ -n "${WIF_RESOURCE_GROUP:-}" ] || die "WIF_RESOURCE_GROUP must name the resource group for the storage account"
        mkdir -p "$SCRATCH" && chmod 700 "$SCRATCH"
        if [ -f "$SCRATCH/app-id.txt" ]; then
            die "a run-created handoff already exists under $SCRATCH - another live-demo leg is or was in flight; run one at a time, destroy before the next, or remove the stale handoff only after confirming no live leg is running"
        fi
        APP_OUT="$(az ad app create --display-name "$APP_NAME" --query "[appId, id]" -o tsv)" \
            || die "app create failed for $APP_NAME"
        APP_ID="$(printf '%s\n' "$APP_OUT" | head -1)"
        APP_OBJ_ID="$(printf '%s\n' "$APP_OUT" | tail -1)"
        [ -n "$APP_ID" ] && [ -n "$APP_OBJ_ID" ] || die "app create returned no appId/id"
        az ad sp create --id "$APP_ID" >/dev/null || die "service-principal create failed for $APP_NAME"
        # The federated credential: the trust statement the whole sample rests on.
        az ad app federated-credential create --id "$APP_OBJ_ID" --name "$FIC_NAME" \
            --parameters "{\"name\":\"$FIC_NAME\",\"issuer\":\"$ISSUER\",\"subject\":\"$SUBJECT\",\"audiences\":[\"$AUDIENCE\"]}" \
            >/dev/null || die "federated credential create failed"
        # Storage: use the named account, creating it only when absent — then and
        # only then may destroy remove it.
        if az storage account show --name "$WIF_STORAGE_ACCOUNT" >/dev/null 2>&1; then
            : # pre-existing account: destroy will leave it untouched
        else
            az storage account create --name "$WIF_STORAGE_ACCOUNT" \
                --resource-group "$WIF_RESOURCE_GROUP" --sku Standard_LRS \
                --query "[properties.primaryEndpoints.blob]" -o tsv >/dev/null \
                || die "storage account create failed for $WIF_STORAGE_ACCOUNT"
            : > "$SCRATCH/created-account.txt"; chmod 600 "$SCRATCH/created-account.txt"
        fi
        SUB_ID="$(az account show --query id -o tsv)"
        ACCOUNT_ID="$(az storage account show --name "$WIF_STORAGE_ACCOUNT" --query id -o tsv)"
        [ -n "$ACCOUNT_ID" ] || die "storage account show returned no resource id"
        az role assignment create --assignee "$APP_ID" \
            --role "Storage Blob Data Reader" --scope "$ACCOUNT_ID" >/dev/null \
            || die "role assignment create failed"
        # Read-backs (exact values, not just presence — the destroy-r2 discipline):
        FIC_COUNT="$(az ad app federated-credential list --id "$APP_OBJ_ID" --query "length(@)" -o tsv)"
        FIC_ISSUER="$(az ad app federated-credential list --id "$APP_OBJ_ID" --query "[0].issuer" -o tsv)"
        FIC_SUBJECT="$(az ad app federated-credential list --id "$APP_OBJ_ID" --query "[0].subject" -o tsv)"
        FIC_AUDS="$(az ad app federated-credential list --id "$APP_OBJ_ID" --query "join(' ', [0].audiences)" -o tsv)"
        ROLE_COUNT="$(az role assignment list --assignee "$APP_ID" --scope "$ACCOUNT_ID" --query "length(@)" -o tsv)"
        [ "$FIC_COUNT" = "1" ] || die "read-back: expected exactly 1 federated credential, found $FIC_COUNT"
        [ "$FIC_ISSUER" = "$ISSUER" ] || die "read-back: federated credential issuer is not $ISSUER (found $FIC_ISSUER)"
        [ "$FIC_SUBJECT" = "$SUBJECT" ] || die "read-back: federated credential subject is not $SUBJECT (found $FIC_SUBJECT)"
        [ "$FIC_AUDS" = "$AUDIENCE" ] || die "read-back: federated credential audience is not $AUDIENCE (found $FIC_AUDS)"
        [ "$ROLE_COUNT" = "1" ] 2>/dev/null || die "read-back: expected 1 role assignment on the account, found $ROLE_COUNT"
        printf '%s\n' "$APP_ID" > "$SCRATCH/app-id.txt"; chmod 600 "$SCRATCH/app-id.txt"
        printf '%s\n' "$WIF_STORAGE_ACCOUNT" > "$SCRATCH/storage-account.txt"; chmod 600 "$SCRATCH/storage-account.txt"
        echo "OK live-workload-identity create: app + service principal + 1 federated credential (environment subject, audience $AUDIENCE), Storage Blob Data Reader on $WIF_STORAGE_ACCOUNT, handoff at 600 (subscription $SUB_ID)"
        ;;
    destroy)
        require_signed_in
        # A complete handoff names the app and the account. Anything less means
        # create stopped part-way: keep every record, say what is there, and stop,
        # rather than print counts this path never read back.
        if [ ! -d "$SCRATCH" ]; then
            echo "ERROR: no handoff at $SCRATCH - nothing recorded, nothing deleted" >&2
            exit 1
        fi
        # -s, not -f: a present but empty record (a truncated write) is no record.
        if [ ! -s "$SCRATCH/app-id.txt" ] || [ ! -s "$SCRATCH/storage-account.txt" ]; then
            echo "INCOMPLETE HANDOFF under $SCRATCH (kept): $(ls -1 "$SCRATCH" | tr '\n' ' ')" >&2
            echo "create stopped part-way; remove what it made by hand (see the files above), then delete the folder" >&2
            exit 1
        fi
        APP_LEFT=0
        # Delete by the id this run recorded, never by display name: a registration
        # that merely shares the name is nobody's to delete. The read-back still
        # counts by display name — leftovers must be seen, not deleted blind.
        if [ -f "$SCRATCH/app-id.txt" ]; then
            RECORDED_APP_ID="$(cat "$SCRATCH/app-id.txt")"
            az ad app delete --id "$RECORDED_APP_ID" >/dev/null \
                || echo "WARN: delete failed for $RECORDED_APP_ID" >&2
            APP_LEFT="$(az ad app list --display-name "$APP_NAME" --query "length(@)" -o tsv)"
        else
            echo "WARN: no app-id.txt under $SCRATCH — refusing to delete any app registration by name; if this run created one, remove it by id" >&2
        fi
        # The role assignment is scoped to the account, not the app: delete it by
        # the recorded scope even if the app list raced.
        if [ -f "$SCRATCH/storage-account.txt" ] && [ -f "$SCRATCH/app-id.txt" ]; then
            ACCOUNT_NAME="$(cat "$SCRATCH/storage-account.txt")"
            DELETE_APP_ID="$(cat "$SCRATCH/app-id.txt")"
            ACCOUNT_ID="$(az storage account show --name "$ACCOUNT_NAME" --query id -o tsv 2>/dev/null)"
            if [ -n "$ACCOUNT_ID" ]; then
                az role assignment delete --assignee "$DELETE_APP_ID" --scope "$ACCOUNT_ID" >/dev/null 2>&1 \
                    || echo "WARN: role assignment delete failed (it may already be gone with the app)" >&2
                ROLE_LEFT="$(az role assignment list --assignee "$DELETE_APP_ID" --scope "$ACCOUNT_ID" --query "length(@)" -o tsv)"
            else
                ROLE_LEFT=0 # the account is gone; its assignments went with it
            fi
            # Storage removal: only what this run minted, and only while empty.
            if [ -f "$SCRATCH/created-account.txt" ] && [ -n "$ACCOUNT_ID" ]; then
                CONTAINERS="$(az storage container list --account-name "$ACCOUNT_NAME" --query "length(@)" -o tsv 2>/dev/null)"
                if [ "$CONTAINERS" = "0" ]; then
                    az storage account delete --ids "$ACCOUNT_ID" --yes >/dev/null \
                        || echo "WARN: storage account delete failed for $ACCOUNT_NAME" >&2
                else
                    echo "WARN: leaving storage account $ACCOUNT_NAME (this run created it but it now holds $CONTAINERS container(s))" >&2
                fi
            fi
        else
            ROLE_LEFT=0
        fi
        # Read-back first, scratch second: created-account.txt is the ONLY thing
        # that authorises removing the storage account this run minted, so a failed
        # read-back must leave the handoff on disk for the retry, not burn it.
        case "$APP_LEFT" in ''|*[!0-9]*) APP_LEFT="unreadable" ;; esac
        case "${ROLE_LEFT:-0}" in ''|*[!0-9]*) ROLE_LEFT="unreadable" ;; esac
        if [ "$APP_LEFT" != "0" ] || [ "${ROLE_LEFT:-0}" != "0" ]; then
            echo "DESTROY-READBACK FAILED: apps left=$APP_LEFT role-assignments left=${ROLE_LEFT:-?} — handoff kept under $SCRATCH for the retry" >&2
            exit 1
        fi
        rm -rf "$SCRATCH"
        echo "OK live-workload-identity destroy: app registrations 0 (SP + federated credential gone with it), role assignments 0, scratch removed"
        ;;
    *)
        echo "usage: live-workload-identity.sh create|destroy|--dry-run" >&2
        exit 2
        ;;
esac
