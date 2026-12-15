package accesslog

// ValidateRows applies the reader's ownership, row and byte bounds to an
// untrusted agent page before returning it to a browser.
func ValidateRows(rows []Row, hosts []string, limit int) []Row {
	p := newPage(Query{Hosts: hosts, Limit: limit})
	for _, raw := range rows {
		row, ok := ValidRow(raw)
		if !ok || !p.wanted(row.Host) {
			continue
		}
		if len(p.rows) >= p.limit || !p.add(row) {
			break
		}
	}
	return p.rows
}
