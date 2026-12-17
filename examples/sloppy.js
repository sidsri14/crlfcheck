res.setHeader("Location", "/next?u=" + req.query.next);
res.writeHead(302, { Location: "/u/" + req.params.id });
res.redirect("/search?q=" + req.query.q);
res.setHeader('Content-Disposition', `attachment; filename="${req.query.name}"`);
// EXAMPLE ONLY - DO NOT USE
