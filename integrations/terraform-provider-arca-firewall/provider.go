package main

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

func NewProvider() *schema.Provider {
	return &schema.Provider{
		Schema: map[string]*schema.Schema{
			"endpoint": {
				Type:        schema.TypeString,
				Optional:    true,
				DefaultFunc: schema.EnvDefaultFunc("ARCA_REST_ENDPOINT", "https://127.0.0.1:9445"),
				Description: "REST API base URL (https://host:port).",
			},
			"username": {
				Type:        schema.TypeString,
				Optional:    true,
				DefaultFunc: schema.EnvDefaultFunc("ARCA_REST_USERNAME", ""),
				Description: "REST API basic auth username.",
			},
			"password": {
				Type:        schema.TypeString,
				Optional:    true,
				Sensitive:   true,
				DefaultFunc: schema.EnvDefaultFunc("ARCA_REST_PASSWORD", ""),
				Description: "REST API basic auth password.",
			},
			"insecure_skip_verify": {
				Type:        schema.TypeBool,
				Optional:    true,
				Default:     false,
				Description: "Skip TLS certificate verification (use only for lab/self-signed certificates).",
			},
			"ca_cert": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Path to an additional PEM CA certificate for the REST API.",
			},
		},
		ResourcesMap: map[string]*schema.Resource{
			"arca_firewall_config": resourceFirewallConfig(),
		},
		DataSourcesMap: map[string]*schema.Resource{
			"arca_firewall_config": dataSourceFirewallConfig(),
		},
		ConfigureContextFunc: configureProvider,
	}
}

func configureProvider(ctx context.Context, d *schema.ResourceData) (interface{}, diag.Diagnostics) {
	client, err := newClient(
		d.Get("endpoint").(string), d.Get("username").(string), d.Get("password").(string),
		d.Get("insecure_skip_verify").(bool), d.Get("ca_cert").(string),
	)
	if err != nil {
		return nil, diag.FromErr(err)
	}
	return client, nil
}

func semanticJSONEqual(a, b string) bool {
	var av, bv any
	if err := json.Unmarshal([]byte(a), &av); err != nil {
		return false
	}
	if err := json.Unmarshal([]byte(b), &bv); err != nil {
		return false
	}
	return reflect.DeepEqual(av, bv)
}

func suppressConfigDiff(k, old, new string, d *schema.ResourceData) bool {
	if strings.TrimSpace(old) == strings.TrimSpace(new) {
		return true
	}
	format, _ := d.Get("format").(string)
	if format == "set" {
		return normalizeSet(old) == normalizeSet(new)
	}
	return semanticJSONEqual(old, new)
}

func normalizeSet(s string) string {
	var lines []string
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		lines = append(lines, strings.Join(strings.Fields(line), " "))
	}
	return strings.Join(lines, "\n")
}

func canonicalJSON(raw []byte) string {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return string(raw)
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return string(raw)
	}
	return string(b)
}

func resourceFirewallConfig() *schema.Resource {
	return &schema.Resource{
		Description:   "Manages the complete arca-firewall configuration via the idempotent REST API.",
		CreateContext: resourceConfigApply,
		ReadContext:   resourceConfigRead,
		UpdateContext: resourceConfigApply,
		DeleteContext: resourceConfigDelete,
		Importer: &schema.ResourceImporter{
			StateContext: schema.ImportStatePassthroughContext,
		},
		Schema: map[string]*schema.Schema{
			"format": {
				Type:     schema.TypeString,
				Optional: true,
				Default:  "json",
				ValidateFunc: func(v interface{}, k string) ([]string, []error) {
					s := v.(string)
					if s != "json" && s != "set" {
						return nil, []error{fmt.Errorf("%s must be json or set", k)}
					}
					return nil, nil
				},
				Description: "Configuration format: json (complete JSON config) or set (SRX-style set commands).",
			},
			"configuration": {
				Type:             schema.TypeString,
				Required:         true,
				DiffSuppressFunc: suppressConfigDiff,
				Description:      "Complete configuration in the selected format. Reapplying an identical configuration is a no-op.",
			},
			"comment": {
				Type:        schema.TypeString,
				Optional:    true,
				Default:     "terraform apply",
				Description: "Revision comment recorded when configuration changes.",
			},
			"hash": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Server-side hash of the committed configuration.",
			},
			"revision": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Current configuration revision index.",
			},
			"diff": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Redacted diff from the last applied update.",
			},
		},
	}
}

func resourceConfigApply(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*Client)
	format := d.Get("format").(string)
	res, err := client.ApplyConfig(format, d.Get("configuration").(string), d.Get("comment").(string))
	if err != nil {
		return diag.FromErr(err)
	}
	d.SetId(res.Hash)
	_ = d.Set("hash", res.Hash)
	_ = d.Set("revision", res.Revision)
	_ = d.Set("diff", res.Diff)
	return nil
}

func resourceConfigRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*Client)
	resp, err := client.GetConfig(true)
	if err != nil {
		return diag.FromErr(err)
	}
	oldHash := d.Get("hash").(string)
	format := d.Get("format").(string)
	if resp.Hash != oldHash {
		if format == "set" {
			_ = d.Set("configuration", resp.Set)
		} else if len(resp.Config) > 0 {
			_ = d.Set("configuration", canonicalJSON(resp.Config))
		}
	}
	_ = d.Set("hash", resp.Hash)
	_ = d.Set("revision", resp.Revision)
	d.SetId(resp.Hash)
	return nil
}

func resourceConfigDelete(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	// Destroy removes the resource from Terraform state only; firewall
	// configuration is intentionally retained to avoid accidental lockout.
	d.SetId("")
	return nil
}

func dataSourceFirewallConfig() *schema.Resource {
	return &schema.Resource{
		Description: "Reads the running arca-firewall configuration.",
		ReadContext: func(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
			client := meta.(*Client)
			resp, err := client.GetConfig(true)
			if err != nil {
				return diag.FromErr(err)
			}
			format := d.Get("format").(string)
			if format == "set" {
				_ = d.Set("configuration", resp.Set)
			} else {
				_ = d.Set("configuration", canonicalJSON(resp.Config))
			}
			_ = d.Set("hash", resp.Hash)
			_ = d.Set("revision", resp.Revision)
			d.SetId(resp.Hash)
			return nil
		},
		Schema: map[string]*schema.Schema{
			"format": {
				Type:        schema.TypeString,
				Optional:    true,
				Default:     "json",
				Description: "Output format: json or set.",
			},
			"configuration": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Current configuration in the selected format.",
			},
			"hash": {
				Type:        schema.TypeString,
				Computed:    true,
				Description: "Server-side configuration hash.",
			},
			"revision": {
				Type:        schema.TypeInt,
				Computed:    true,
				Description: "Current revision index.",
			},
		},
	}
}
