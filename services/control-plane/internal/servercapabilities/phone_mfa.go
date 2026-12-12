package servercapabilities

import "github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/config"

func phoneMFARoutes(routes []config.PhoneMFARoute) []string {
	if len(routes) == 0 {
		return nil
	}
	public := make([]string, len(routes))
	for i, route := range routes {
		public[i] = string(route)
	}
	return public
}
