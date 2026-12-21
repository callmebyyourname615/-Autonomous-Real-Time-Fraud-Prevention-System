package observations

import (
	_ "embed"
	"encoding/json"
)

//go:embed emv_currencies.json
var emvCurrencyData []byte

type qrCurrency struct {
	Numeric    string `json:"numeric"`
	Alpha      string `json:"alpha"`
	MinorUnits *int   `json:"minorUnits"`
}

var emvCurrencies = func() map[string]qrCurrency {
	var d struct {
		Currencies []qrCurrency `json:"currencies"`
	}
	out := map[string]qrCurrency{}
	if json.Unmarshal(emvCurrencyData, &d) != nil {
		return out
	}
	for _, c := range d.Currencies {
		out[c.Numeric] = c
	}
	return out
}()
