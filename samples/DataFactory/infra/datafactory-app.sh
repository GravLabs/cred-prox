#!/usr/bin/env bash
# M57: mint the Entra app registration the Azure Data Factory example's gateway
# validates caller tokens against, and bind the factory's managed identity to it.
#
# Verbs:
#   create    - app registration + service principal + the two app roles
#               (read-records, read-orders); assign both roles to the factory
#               identity when FACTORY_MI_OBJECT_ID is exported. Writes ids to
#               <scratch>/ (0600); never prints a value.
#   destroy   - delete the registration (roles and assignments die with it);
#               read back that nothing named for this example remains; wipe scratch.
#   --dry-run [create|destroy] - print what the verb would run, run nothing
#                   (create is the default; dryness verified with a stub az).
#
# Audience: the registration's identifier is api://<appId> (a fixed api://
# name is refused by many tenants' default protection policy) and it asks for
# v2 access tokens, whose aud is the client id - so the gateway's audience and
# the linked service's aadResourceId are the client id, written to scratch.
#
# The two vendor credentials (session password, mTLS client password) belong to
# the stand-ins, not Entra - deploy-note.md mints those with az deploy params.
#
# Offline contract in this change: bash -n only. create/destroy belong to the
# separately approved live run; whoever runs them owns the tenant side effects.
#
# Scratch layout: ${CREDPROX_M57_SCRATCH:-/tmp/credprox-m57-scratch}, mode 700,
# one 0600 file per id. No secret value ever enters argv, output, or git.
set -u -o pipefail

RES_NAME='credprox-factory-demo'
ROLE_RECORDS='read-records'
ROLE_ORDERS='read-orders'
SCRATCH="${CREDPROX_M57_SCRATCH:-/tmp/credprox-m57-scratch}"
FACTORY_MI_OBJECT_ID="${FACTORY_MI_OBJECT_ID:-}"
GRAPH='https://graph.microsoft.com/v1.0'
DRY=0

die() { echo "ERROR: $*" >&2; exit 1; }

# One app-role JSON object: value/displayName from $1, description $2, uuid $3.
role_json() {
    # One format string, built in pieces: a backslash continuation between two
    # quoted chunks would hand printf the second chunk as its format argument
    # (bash does not merge adjacent literals) and silently corrupt this JSON.
    local fmt='{"allowedMemberTypes":["Application"],"description":"%s",'
    fmt="$fmt\"displayName\":\"%s\",\"id\":\"%s\",\"isEnabled\":true,\"value\":\"%s\"}"
    printf "$fmt" "$2" "$1" "$3" "$1"
}

usage() {
    echo "usage: datafactory-app.sh create|destroy|--dry-run [create|destroy]" >&2
    exit 2
}

require_signed_in() {
    command -v az >/dev/null || die "az CLI not on PATH"
    az account get-access-token >/dev/null 2>&1 \
        || die "not signed in to az (az login first)"
}

run() {
    if [ "$DRY" = 1 ]; then
        echo "DRY: $*"
        return 0
    fi
    "$@"
}

do_create() {
    require_signed_in
    local out app_id obj_id
    if [ "$DRY" = 1 ]; then
        # Placeholders keep the printed plan complete; command substitution
        # would run az here even under --dry-run, so lookups stay behind DRY.
        out="$(printf '%s\t%s\n' '<app-id>' '<app-object-id>')"
    else
        # Re-runnable: reuse this example's registration when it already exists
        # (the second create, after the deploy, only adds the role assignments).
        local found
        found="$(az ad app list --display-name "$RES_NAME" --query 'length(@)' -o tsv)" \
            || die "app lookup by name failed"
        [ -n "$found" ] || die "app lookup by name returned nothing readable"
        [ "$found" -le 1 ] 2>/dev/null \
            || die "$found registrations are named $RES_NAME - resolve that by hand first"
        out="$(az ad app list --display-name "$RES_NAME" --query "[0].[appId, id]" -o tsv)" \
            || die "app lookup by name failed"
        if [ "$found" = "1" ] && [ -z "$out" ]; then
            die "one registration is named $RES_NAME but its ids were unreadable"
        fi
        if [ -n "$out" ]; then
            # Adopt only a registration this script shaped: no identifier yet, or
            # exactly api://<its own appId>. Anything else is someone else's app.
            local adopt_id adopt_uris
            adopt_id="$(printf '%s\n' "$out" | cut -f1)"
            adopt_uris="$(az ad app show --id "$adopt_id" --query "join(' ', identifierUris)" -o tsv)" \
                || die "could not read the existing registration's identifiers"
            case "$adopt_uris" in
                ''|"api://$adopt_id") ;;
                *) die "an app named $RES_NAME exists with foreign identifiers - not adopting it" ;;
            esac
        fi
        if [ -z "$out" ]; then
            # Single-tenant (the default audience): the gateway trusts one tenant.
            out="$(az ad app create --display-name "$RES_NAME" \
                --query "[appId, id]" -o tsv)" \
                || die "app create failed for $RES_NAME"
        fi
    fi
    app_id="$(printf '%s\n' "$out" | tr '\t' '\n' | sed -n 1p)"
    obj_id="$(printf '%s\n' "$out" | tr '\t' '\n' | sed -n 2p)"
    [ -n "$app_id" ] && [ -n "$obj_id" ] || die "app create/lookup returned no ids"
    if [ "$DRY" != 1 ]; then
        mkdir -p "$SCRATCH" && chmod 700 "$SCRATCH"
        printf '%s\n' "$app_id" > "$SCRATCH/app-id.txt" && chmod 600 "$SCRATCH/app-id.txt"
        printf '%s\n' "$obj_id" > "$SCRATCH/app-object-id.txt" && chmod 600 "$SCRATCH/app-object-id.txt"
    fi
    if [ "$DRY" = 1 ] || [ -z "$(az ad sp list --filter "appId eq '$app_id'" --query '[0].id' -o tsv)" ]; then
        if [ "$DRY" = 1 ]; then
            run az ad sp create --id "$app_id"
        else
            az ad sp create --id "$app_id" >/dev/null \
                || die "service-principal create failed"
        fi
    fi

    # Roles and identifierUris go through Graph PATCH: az ad app update --set is
    # rejected on these schemas (same finding as the sibling agent-tokens script).
    # api://<appId> is the identifier form every tenant accepts (a fixed api://
    # name is refused by the default app-instance protection policy), and v2
    # access tokens carry the v2 issuer the gateway's Authority names with the
    # API's client id (a GUID) as aud - so the audience is the client id.
    run az rest --method PATCH \
        --uri "$GRAPH/applications/$obj_id" \
        --body "{\"identifierUris\":[\"api://$app_id\"],\"api\":{\"requestedAccessTokenVersion\":2}}" \
        || die "identifierUris patch failed"
    local have_roles=0
    if [ "$DRY" != 1 ]; then
        have_roles="$(az rest --method GET --uri "$GRAPH/applications/$obj_id" \
            --query 'length(appRoles)' -o tsv)" || die "appRoles read failed"
        case "$have_roles" in ''|*[!0-9]*) die "appRoles readback was not a count" ;; esac
    fi
    if [ "$have_roles" = "0" ]; then
        local roles body rr ro
        rr="$(role_json "$ROLE_RECORDS" 'Pipeline may call the records route.' \
            "$(uuidgen)")"
        ro="$(role_json "$ROLE_ORDERS" 'Pipeline may call the orders route.' \
            "$(uuidgen)")"
        roles="[$rr,$ro]"
        body="{\"appRoles\":$roles}"
        run az rest --method PATCH \
            --uri "$GRAPH/applications/$obj_id" \
            --body "$body" || die "appRoles patch failed"
    fi

    if [ -n "$FACTORY_MI_OBJECT_ID" ] && [ "$DRY" != 1 ]; then
        local role_id sp_id assign_body value held
        sp_id="$(az ad sp list --filter "appId eq '$app_id'" \
            --query '[0].id' -o tsv)"
        [ -n "$sp_id" ] || die "gateway service principal unreadable"
        for value in "$ROLE_RECORDS" "$ROLE_ORDERS"; do
            role_id="$(az rest --method GET \
                --uri "$GRAPH/applications/$obj_id" \
                --query "appRoles[?value=='$value'].id | [0]" -o tsv)"
            [ -n "$role_id" ] || die "role $value not found on the registration"
            held="$(az rest --method GET \
                --uri "$GRAPH/servicePrincipals/$FACTORY_MI_OBJECT_ID/appRoleAssignments" \
                --query "length(value[?appRoleId=='$role_id'])" -o tsv)" \
                || die "could not read the factory identity's role assignments"
            case "$held" in ''|*[!0-9]*) die "role assignment readback was not a count" ;; esac
            [ "$held" = "0" ] || continue
            assign_body="{\"principalId\":\"$FACTORY_MI_OBJECT_ID\","
            assign_body="$assign_body\"resourceId\":\"$sp_id\","
            assign_body="$assign_body\"appRoleId\":\"$role_id\"}"
            az rest --method POST \
                --uri "$GRAPH/servicePrincipals/$FACTORY_MI_OBJECT_ID/appRoleAssignments" \
                --body "$assign_body" >/dev/null \
                || die "app role $value assignment to the factory identity failed"
        done
    elif [ -z "$FACTORY_MI_OBJECT_ID" ]; then
        echo "NOTE: FACTORY_MI_OBJECT_ID not set - no identity is given the roles on this pass." >&2
        echo "      After deploy: az datafactory show ... --query identity.principalId," >&2
        echo "      then re-run create with it exported (create is re-runnable)." >&2
    fi

    if [ "$DRY" != 1 ]; then
        printf '%s\n' "api://$app_id" > "$SCRATCH/resource-uri.txt" && chmod 600 "$SCRATCH/resource-uri.txt"
        printf '%s\n' "$app_id" > "$SCRATCH/audience.txt" && chmod 600 "$SCRATCH/audience.txt"
        echo "OK datafactory-app create: ids, resource URI (aadResourceId) and audience written to $SCRATCH (values not shown)"
    else
        echo "DRY plan: reuse or create registration $RES_NAME (single tenant), sp," \
            "identifierUris api://<appId> + v2 tokens, roles $ROLE_RECORDS + $ROLE_ORDERS," \
            "optional factory assignment of both roles."
    fi
}

do_destroy() {
    require_signed_in
    local app_id
    if [ "$DRY" = 1 ] && [ ! -f "$SCRATCH/app-id.txt" ]; then
        app_id='<app-id>'
    else
        [ -f "$SCRATCH/app-id.txt" ] \
            || die "no app-id file in scratch - create did not run here"
        app_id="$(cat "$SCRATCH/app-id.txt")"
    fi
    run az ad app delete --id "$app_id" || die "app delete failed for $app_id"
    if [ "$DRY" != 1 ]; then
        local left
        local listed
        listed="$(az ad app list --display-name "$RES_NAME" --query '[].appId' -o tsv)" \
            || die "destroy readback failed - registration state unknown; scratch kept"
        left="$(printf '%s' "$listed" | grep -c . || true)"
        rm -rf "$SCRATCH"
        if [ "$left" != "0" ]; then
            echo "DESTROY-READBACK FAILED: registrations left for $RES_NAME = $left" >&2
            exit 1
        fi
        echo "OK datafactory-app destroy: registration 0, scratch removed"
    fi
}

case "${1:-}" in
    --dry-run)
        DRY=1
        case "${2:-create}" in
            create)  do_create ;;
            destroy) do_destroy ;;
            *)       usage ;;
        esac ;;
    create)    do_create ;;
    destroy)   do_destroy ;;
    *)         usage ;;
esac
