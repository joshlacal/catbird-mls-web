//! Browser subscription setup through the public worker API. Overlay the existing in-memory
//! fake service so the normal enrollment, PDS, OPFS and encrypted room fixtures stay in use.

use super::*;
use catbird_mls_web::wasm_error::js_error_diagnostic;

#[wasm_bindgen(inline_js = r#"
let state;
export function installInventory(device, coords) {
    const fake = globalThis.fetch;
    const {jsonReply} = globalThis.__catbirdTestFetch;
    const methods = ["getConversations", "getPendingWelcomes", "getLeafRecoveryInbox"];
    const coordinates = coords ? JSON.parse(coords) : undefined;
    const versions = ["1", "2"];
    const sid = "inventory-session-0123456789abcdef";
    const cursor = "opaque-event-fence";
    const expiry = new Date(Date.now() + 900000).toISOString();
    const scope = {supportedProtocolVersions: versions, scopeDigest: {$bytes: btoa("s".repeat(32))}};
    inventoryFault("");
    globalThis.fetch = async request => {
        const url = new URL(request.url);
        const nsid = url.pathname.slice("/xrpc/".length);
        const method = nsid.split(".").pop();
        const reply = (body, status) => jsonReply(request.url, body, status);
        const bad = () => reply({error: "UnexpectedInventoryRequest"}, 400);
        const {fault, calls} = state;
        if (fault === "legacy") return fake(request);
        if (method === "acknowledgeWelcome") {
            calls.push("ack");
            if (fault === "failedAck") return reply({error:"Unavailable"}, 503);
            return reply({acknowledged:true});
        }
        if (method === "getEntries") {
            calls.push("entries");
            if (fault === "failedEntries") return reply({error:"Unavailable"}, 503);
        }
        if (!methods.includes(method) && method !== "getSubscriptionTicket") return fake(request);
        const header = request.headers.get("catbird-chat-read");
        if (!header || !request.headers.has("catbird-chat-read-signature")) return bad();
        const claim = JSON.parse(atob(header.replace(/-/g, "+").replace(/_/g, "/")));
        if (claim.nsid !== nsid || claim.deviceId !== device) return bad();
        if (method === "getSubscriptionTicket") {
            calls.push("ticket");
            if (request.method !== "POST" || url.search) return bad();
            const body = await request.json();
            if (body.actorDeviceId !== device || body.inventorySessionId !== sid || body.eventCursor !== cursor ||
                JSON.stringify(body.supportedProtocolVersions) !== JSON.stringify(versions) ||
                claim.query !== "eventCursor=" + cursor + "&inventorySessionId=" + sid) return bad();
            if (fault === "refused") {
                const response = reply({error:"RateLimited"}, 429);
                response.headers.set("Retry-After", "45");
                return response;
            }
            const output = {endpoint:"wss://ds.catbird.test/xrpc/blue.catbird.chat.subscribeEvents",
                ticket:"t".repeat(40), expiresAt:expiry, inventoryScope:scope};
            if (fault === "ticketCursor") output.eventCursor = "other";
            if (fault === "ticketScope") delete output.inventoryScope;
            if (fault === "noTicket") delete output.ticket;
            return reply(output);
        }
        const domain = methods.indexOf(method);
        const q = url.searchParams;
        const nextPage = method + "-next";
        const second = q.has("pageCursor");
        calls.push(method + (second ? "2" : "1"));
        if (request.method !== "GET" || claim.query !== url.search.slice(1) ||
            q.get("actorDeviceId") !== device || q.get("limit") !== "100" ||
            JSON.stringify(q.getAll("supportedProtocolVersions")) !== JSON.stringify(versions) ||
            q.get("inventorySessionId") !== (domain === 0 ? null : sid) ||
            (second && fault !== "pageLimit" && q.get("pageCursor") !== nextPage)) return bad();
        const page = {items:[], hasMore:!second, inventorySessionId:sid,
            snapshotEventCursor:cursor, snapshotExpiresAt:expiry, inventoryScope:scope};
        if (!second) page.nextPageCursor = nextPage;
        if (domain === 0 && !second) {
            if (fault === "noSession") delete page.inventorySessionId;
            if (fault === "noCursor") delete page.snapshotEventCursor;
            if (fault === "emptyCursor") page.snapshotEventCursor = "";
            if (fault === "noExpiry") delete page.snapshotExpiresAt;
            if (fault === "expired") page.snapshotExpiresAt = "2020-01-01T00:00:00Z";
            if (fault === "unfinished") delete page.nextPageCursor;
            if (fault === "pageLimit" && !second) page.nextPageCursor = "1";
        }
        if (domain === 0 && second) {
            if (coordinates) page.items = [{state:{coordinates, conversationKind:"group", participants:[]}}];
            if (fault === "session") page.inventorySessionId = sid + "-other";
            if (fault === "pageLimit") {
                const n = Number(q.get("pageCursor"));
                if (n > 99) return bad();
                Object.assign(page, {hasMore:true, nextPageCursor:String(n+1)});
            }
            if (fault === "repeat") Object.assign(page, {hasMore:true, nextPageCursor:nextPage});
            if (fault === "trailingCursor") page.nextPageCursor = nextPage;
            if (fault === "malformed") page.items = [{}];
            if (fault === "oversized") page.items = Array(101).fill({});
        }
        if (domain === 1 && second) {
            if (coordinates) page.items = [{
                welcomeId:"01234567-89ab-4cde-8123-456789abcdef", coordinates, status:"pending", transitionSeq:1,
            }];
            if (fault === "expiry") page.snapshotExpiresAt = new Date(Date.now()+600000).toISOString();
            if (fault === "scope") delete page.inventoryScope;
            if (fault === "badWelcome") page.items = [{conversationId:"room-without-a-welcome"}];
        }
        if (domain === 2 && second) {
            if (state.onInbox) state.onInbox();
            if (fault === "badInbox") page.items = [{}];
            if (fault === "cursor") page.snapshotEventCursor = "different-event";
            if (fault === "missingItems") delete page.items;
            if (fault === "inbox") return reply({error:"InventorySessionExpired"}, 400);
        }
        return reply(page);
    };
}
export function inventoryFault(fault) { state = {fault, calls:[]}; }
export function onInbox(f) { state.onInbox = f; }
export function inventoryCalls() { return state.calls.join(","); }
"#)]
extern "C" {
    fn installInventory(device: &str, coords: &str);
    fn inventoryFault(fault: &str);
    fn onInbox(f: &js_sys::Function);
    fn inventoryCalls() -> String;
}

async fn empty_client() -> catbird_mls_web::WasmMlsClient {
    let did = fresh_plc_did("subscription");
    enroll(&did, BOB_DEVICE).await;
    installInventory(BOB_DEVICE, "");
    open_client(&did, BOB_DEVICE).await
}

async fn assert_failure(
    client: &catbird_mls_web::WasmMlsClient,
    fault: &str,
    issued: bool,
) -> String {
    inventoryFault(fault);
    let Err(error) = client.prepare_subscription_ticket().await else {
        panic!("unexpected subscription success for {fault}");
    };
    let calls = inventoryCalls();
    assert_eq!(
        calls.matches("ticket").count(),
        usize::from(issued),
        "{fault}: {calls}"
    );
    let diagnostic = js_error_diagnostic(&error);
    assert!(
        !diagnostic.contains("UnexpectedInventoryRequest"),
        "{fault}: {calls}"
    );
    diagnostic
}

#[wasm_bindgen_test]
async fn applies_encrypted_catchup_and_second_page_welcome_before_ticket() {
    let _guard = install_perf_ds();
    let alice = fresh_plc_did("subscribealice");
    let bob = fresh_plc_did("subscribebob");
    enroll(&alice, ALICE_DEVICE).await;
    enroll(&bob, BOB_DEVICE).await;
    let cid = uuid::Uuid::new_v4().to_string();
    let coords = {
        let alice_db = account_db(&alice);
        let bob_db = account_db(&bob);
        seed_one_group(&alice, &alice_db, &bob, &bob_db, &cid, "Subscribe");
        bob_db
            .backend()
            .get_account_meta(&format!("conversation_coords:{cid}"))
            .unwrap()
            .unwrap()
    };
    let alice = open_client(&alice, ALICE_DEVICE).await;
    let client = open_client(&bob, BOB_DEVICE).await;
    alice
        .send_message(
            cid.clone(),
            uuid::Uuid::new_v4().to_string(),
            "before subscribe".into(),
        )
        .await
        .unwrap();
    installInventory(BOB_DEVICE, &coords);
    assert!(assert_failure(&client, "failedEntries", false)
        .await
        .contains("Unavailable"));
    assert!(assert_failure(&client, "failedAck", false)
        .await
        .contains("Unavailable"));
    inventoryFault("");
    let ticket: Value =
        serde_wasm_bindgen::from_value(client.prepare_subscription_ticket().await.unwrap())
            .unwrap();
    assert_eq!(ticket["eventCursor"], "opaque-event-fence");
    assert_eq!(inventoryCalls(), "getConversations1,getConversations2,getPendingWelcomes1,getPendingWelcomes2,ack,entries,getLeafRecoveryInbox1,getLeafRecoveryInbox2,ticket");
    drop(client);
    let reopened = open_client(&bob, BOB_DEVICE).await;
    let rows = reopened.list_messages(cid, None, 10).unwrap();
    assert_eq!(js_sys::Array::from(&rows).length(), 1);
}

#[wasm_bindgen_test]
async fn incomplete_inventories_never_request_a_ticket() {
    let _guard = install_perf_ds();
    let client = empty_client().await;
    for fault in [
        "noSession",
        "noCursor",
        "emptyCursor",
        "noExpiry",
        "expired",
        "unfinished",
        "session",
        "repeat",
        "trailingCursor",
        "malformed",
        "oversized",
        "expiry",
        "scope",
        "badWelcome",
        "cursor",
        "missingItems",
        "badInbox",
        "inbox",
        "pageLimit",
    ] {
        let diagnostic = assert_failure(&client, fault, false).await;
        assert!(diagnostic.contains("Inventory"), "{fault}");
        if fault == "pageLimit" {
            assert_eq!(inventoryCalls().split(',').count(), 100);
        }
    }
}

#[wasm_bindgen_test]
async fn refusal_or_inconsistent_ticket_requires_a_fresh_pass() {
    let _guard = install_perf_ds();
    let client = empty_client().await;
    for fault in ["ticketCursor", "ticketScope", "noTicket"] {
        assert_failure(&client, fault, true).await;
    }
    let diagnostic = assert_failure(&client, "refused", true).await;
    assert!(diagnostic.contains("RateLimited") && diagnostic.contains("45"));
    inventoryFault("");
    client.prepare_subscription_ticket().await.unwrap();
    assert_eq!(inventoryCalls(), "getConversations1,getConversations2,getPendingWelcomes1,getPendingWelcomes2,getLeafRecoveryInbox1,getLeafRecoveryInbox2,ticket");
}

#[wasm_bindgen_test]
async fn ordinary_sync_accepts_legacy_inventory_without_minting_a_ticket() {
    let _guard = install_perf_ds();
    let client = empty_client().await;
    inventoryFault("legacy");
    resetPerfCounts();
    client.sync().await.unwrap();
    let counts: Value = serde_json::from_str(&getPerfCountsJson()).unwrap();
    assert_eq!(counts["blue.catbird.chat.getConversations"], 2);
    assert_eq!(counts["blue.catbird.chat.getPendingWelcomes"], 1);
    assert!(assert_failure(&client, "legacy", false)
        .await
        .contains("InventoryIncomplete"));
    let counts: Value = serde_json::from_str(&getPerfCountsJson()).unwrap();
    assert_eq!(counts["blue.catbird.chat.getConversations"], 3);
    assert!(counts
        .get("blue.catbird.chat.getSubscriptionTicket")
        .is_none());
}

#[wasm_bindgen_test]
async fn replacing_the_session_during_recovery_blocks_the_ticket() {
    let _guard = install_perf_ds();
    let client = Rc::new(empty_client().await);
    let fixture = Rc::clone(&client);
    let clear = Closure::<dyn FnMut()>::new(move || fixture.set_auth_token(None));
    onInbox(clear.as_ref().unchecked_ref());
    let error = client.prepare_subscription_ticket().await.unwrap_err();
    assert!(js_error_diagnostic(&error).contains("AccountSessionChanged"));
    assert!(inventoryCalls().ends_with("getLeafRecoveryInbox2"));
}
