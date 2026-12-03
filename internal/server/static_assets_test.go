package server_test

import _ "embed"

// The shipped page scripts and stylesheets, for the tests that read or run them.

//go:embed static/access.js
var srcAccessJS string

//go:embed static/agent.js
var srcAgentJS string

//go:embed static/agents.js
var srcAgentsJS string

//go:embed static/app.css
var srcAppCSS string

//go:embed static/app.js
var srcAppJS string

//go:embed static/audit.js
var srcAuditJS string

//go:embed static/base.css
var srcBaseCSS string

//go:embed static/charter.js
var srcCharterJS string

//go:embed static/docs.css
var srcDocsCSS string

//go:embed static/history.js
var srcHistoryJS string

//go:embed static/inbox.js
var srcInboxJS string

//go:embed static/keys.js
var srcKeysJS string

//go:embed static/modelpage.js
var srcModelPageJS string

//go:embed static/nav.js
var srcNavJS string

//go:embed static/passkeys.js
var srcPasskeysJS string

//go:embed static/people.js
var srcPeopleJS string

//go:embed static/pools.js
var srcPoolsJS string

//go:embed static/proposal.js
var srcProposalJS string

//go:embed static/request.js
var srcRequestJS string

//go:embed static/signin.js
var srcSigninJS string

//go:embed static/site.js
var srcSiteJS string

//go:embed static/slack.js
var srcSlackJS string

//go:embed static/theme.css
var srcThemeCSS string

//go:embed static/util.js
var srcUtilJS string

// The node harnesses run a page script on top of a fake DOM. In the browser
// util.js is loaded before the page script, so a harness copy carries the
// same prefix and the script finds the global aja. util.js touches no DOM
// at load time, so it can come before the fake DOM.
var (
	harnessAccessJS   = srcUtilJS + "\n" + srcAccessJS
	harnessAgentsJS   = srcUtilJS + "\n" + srcAgentsJS
	harnessAuditJS    = srcUtilJS + "\n" + srcAuditJS
	harnessHistoryJS  = srcUtilJS + "\n" + srcHistoryJS
	harnessInboxJS    = srcUtilJS + "\n" + srcInboxJS
	harnessPasskeysJS = srcUtilJS + "\n" + srcPasskeysJS
	harnessPeopleJS   = srcUtilJS + "\n" + srcPeopleJS
	harnessProposalJS = srcUtilJS + "\n" + srcProposalJS
	harnessRequestJS  = srcUtilJS + "\n" + srcRequestJS
)
