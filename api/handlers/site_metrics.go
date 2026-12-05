package handlers

import (
	"net/http"
	"strings"

	"hoatzingenz-protection/api/services"
)

// HandleWebsiteMetrics serves individual per-website CPU, RAM, process, and traffic graphs.
//
//	GET /api/v1/website/metrics?domain=<domain>&range=<5m|15m|1h|6h|24h>
func (h *APIHandler) HandleWebsiteMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}
	domain := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("domain")))
	if domain == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "domain query parameter is required"})
		return
	}
	rangeParam := r.URL.Query().Get("range")
	collector := services.GetSiteMetricsCollector()
	resp := collector.GetSiteMetrics(domain, rangeParam)
	writeJSON(w, http.StatusOK, map[string]interface{}{"data": resp})
}

// HandleWebsitesMetricsSummary returns compact CPU/RAM snapshots + mini sparklines for all websites.
//
//	GET /api/v1/websites/metrics/summary
func (h *APIHandler) HandleWebsitesMetricsSummary(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "Method not allowed"})
		return
	}
	collector := services.GetSiteMetricsCollector()
	summaries := collector.GetAllSiteSummaries()
	if sc := scopeFrom(r); sc != nil && !sc.Admin {
		filtered := make(map[string]services.WebsiteMiniMetrics)
		for dom, m := range summaries {
			if sc.siteAllowed(dom) {
				filtered[dom] = m
			}
		}
		summaries = filtered
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"data": summaries})
}
