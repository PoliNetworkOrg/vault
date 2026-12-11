// Vaultwarden ends single sign-on at {DOMAIN}/sso-connector.html?code=…&state=…; when the client runs on another host,
// the deployment bounces that request here with the same query. Only `code` and `state` go on to the app, whose
// `/#/sso` route checks the state against the sign-in started in this tab. `replace` keeps the code out of history.
try {
  var query = new URLSearchParams(location.search)
  var next = new URLSearchParams()
  var code = query.get("code")
  var state = query.get("state")
  if (code) next.set("code", code)
  if (state) next.set("state", state)
  location.replace(new URL("./#/sso?" + next.toString(), location.href).href)
} catch (error) {
  console.error(error)
}
