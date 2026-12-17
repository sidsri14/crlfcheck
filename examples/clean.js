const ALLOWED_PATHS = new Set(["/home", "/docs"]);
function safeRedirect(res, next) {
  const target = ALLOWED_PATHS.has(next) ? next : "/";
  res.setHeader("Location", target);
  res.statusCode = 302;
  res.end();
}
