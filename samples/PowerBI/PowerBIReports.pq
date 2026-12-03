// PowerBIReports.pq — the Power Query (M) behind the demo report.
//
// Paste into Power BI Desktop: Home > Transform Data > Home > Advanced Editor
// of a blank query, or use Get Data > Blank Query and the Advanced Editor.
//
// The gateway (samples/PowerBI, http://localhost:5113) pages the vendor's
// /records feed and performs the vendor's session login itself. The report
// authenticates to the gateway with its own caller key, sent as the api-key
// query parameter.
//
// Why this shape works: Web.Contents' ApiKeyName option names a key that is
// sent as a URL query-string parameter. This caller opts into exactly that
// shape — CredProx:Callers:powerbi-report:QueryParameterName is set to
// api-key — so the gateway reads the caller key from the parameter, then
// strips it before forwarding; the vendor never sees it. The header shape
// (Headers = [ #"X-API-Key" = Key ]) works too. A caller with no
// QueryParameterName gets 401 on the query shape, and a request that repeats
// the parameter is refused rather than guessed at. The weaker property (the
// key rides the URL, which the host's request log records) is in README.md.
//
// The demo key is public by design. Replace it with your own caller key before
// pointing a real report anywhere.

let
    Gateway = "http://localhost:5113",
    Key = "powerbi-report-key-2026",

    FetchPage = (cursor as nullable text) as record =>
        let
            Options = [
                RelativePath = "records",
                ApiKeyName = "api-key",
                ApiKey = Key,
                Query = if cursor = null then [] else [ cursor = cursor ]
            ]
        in
            Json.Document(Web.Contents(Gateway, Options)),

    // List.Generate walks the cursor pages. The transform yields the current
    // page's rows, and the step stops walking once a page says hasMore = false,
    // so the last page is still yielded before the walk ends. Guard < 5 is the
    // safety cap against a vendor that never stops paging.
    Pages = List.Generate(
        () => [ Page = FetchPage(null), Yielded = false, Guard = 0 ],
        each [Guard] < 5 and not [Yielded],
        each [
            Yielded = not [Page][hasMore],
            Page = if [Page][hasMore] then FetchPage([Page][nextCursor]?) else [Page],
            Guard = [Guard] + 1
        ],
        each [Page][rows]
    ),

    Rows = List.Combine(Pages),
    Report = Table.FromRecords(Rows)
in
    Report
