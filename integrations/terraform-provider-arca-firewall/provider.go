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
			"arca_firewall_zone":   resourceFirewallZone(),
			"arca_firewall_policy": resourceFirewallPolicy(),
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

func resourceFirewallZone() *schema.Resource {
	return &schema.Resource{
		Description:   "Manages one security zone via the partial REST API, preserving unrelated configuration.",
		CreateContext: resourceZoneApply,
		ReadContext:   resourceZoneRead,
		UpdateContext: resourceZoneApply,
		DeleteContext: resourceZoneDelete,
		Importer: &schema.ResourceImporter{
			StateContext: schema.ImportStatePassthroughContext,
		},
		Schema: map[string]*schema.Schema{
			"name": {
				Type:        schema.TypeString,
				Required:    true,
				ForceNew:    true,
				Description: "Zone name.",
			},
			"comment": {
				Type:        schema.TypeString,
				Optional:    true,
				Default:     "terraform zone",
				Description: "Revision comment recorded when the zone changes.",
			},
			"expected_hash": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Optional optimistic-concurrency hash; mismatch returns a conflict error.",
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
		},
	}
}

func resourceZoneApply(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*Client)
	name := d.Get("name").(string)
	res, err := client.PutZone(name, d.Get("comment").(string), d.Get("expected_hash").(string))
	if err != nil {
		return diag.FromErr(err)
	}
	d.SetId(name)
	_ = d.Set("hash", res.Hash)
	_ = d.Set("revision", res.Revision)
	return nil
}

func resourceZoneRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*Client)
	name := d.Get("name").(string)
	if name == "" {
		name = d.Id()
	}
	res, err := client.GetZone(name)
	if err != nil {
		return diag.FromErr(err)
	}
	if !res.Exists {
		d.SetId("")
		return nil
	}
	_ = d.Set("name", res.Name)
	_ = d.Set("hash", res.Hash)
	_ = d.Set("revision", res.Revision)
	d.SetId(name)
	return nil
}

func resourceZoneDelete(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*Client)
	name := d.Get("name").(string)
	if name == "" {
		name = d.Id()
	}
	if _, err := client.DeleteZone(name, d.Get("comment").(string), d.Get("expected_hash").(string)); err != nil {
		return diag.FromErr(err)
	}
	d.SetId("")
	return nil
}

func policySchema() map[string]*schema.Schema {
	return map[string]*schema.Schema{
		"name":                     {Type: schema.TypeString, Required: true, ForceNew: true, Description: "Policy name."},
		"from_zone":                {Type: schema.TypeString, Required: true, ForceNew: true, Description: "Source zone."},
		"to_zone":                  {Type: schema.TypeString, Required: true, ForceNew: true, Description: "Destination zone."},
		"protocol":                 {Type: schema.TypeString, Optional: true, Default: "any", Description: "Protocol match."},
		"destination_port":         {Type: schema.TypeInt, Optional: true, Description: "Destination port match."},
		"application":              {Type: schema.TypeString, Optional: true, Description: "Application or application-set match."},
		"dynamic_applications":     {Type: schema.TypeList, Optional: true, Elem: &schema.Schema{Type: schema.TypeString}, Description: "Applications the flow is identified as: any, none or names such as junos:HTTP."},
		"source_address":           {Type: schema.TypeString, Optional: true, Description: "Source address/CIDR match."},
		"source_address_book":      {Type: schema.TypeString, Optional: true, Description: "Source address book."},
		"source_address_refs":      {Type: schema.TypeList, Optional: true, Elem: &schema.Schema{Type: schema.TypeString}, Description: "Source address references."},
		"destination_address":      {Type: schema.TypeString, Optional: true, Description: "Destination address/CIDR match."},
		"destination_address_book": {Type: schema.TypeString, Optional: true, Description: "Destination address book."},
		"destination_address_refs": {Type: schema.TypeList, Optional: true, Elem: &schema.Schema{Type: schema.TypeString}, Description: "Destination address references."},
		"description":              {Type: schema.TypeString, Optional: true, Description: "Policy description."},
		"scheduler_name":           {Type: schema.TypeString, Optional: true, Description: "Schedule name."},
		"log_session_init":         {Type: schema.TypeBool, Optional: true, Default: false, Description: "Log session start."},
		"log_session_close":        {Type: schema.TypeBool, Optional: true, Default: false, Description: "Log session close."},
		"action":                   {Type: schema.TypeString, Optional: true, Default: "permit", Description: "permit or deny."},
		"inspect":                  {Type: schema.TypeBool, Optional: true, Default: false, Description: "Enable synchronous inline inspection."},
		"inactive":                 {Type: schema.TypeBool, Optional: true, Default: false, Description: "Deactivate the policy."},
		"comment":                  {Type: schema.TypeString, Optional: true, Default: "terraform policy", Description: "Revision comment."},
		"expected_hash":            {Type: schema.TypeString, Optional: true, Description: "Optional optimistic-concurrency hash."},
		"hash":                     {Type: schema.TypeString, Computed: true, Description: "Server-side configuration hash."},
		"revision":                 {Type: schema.TypeInt, Computed: true, Description: "Current configuration revision index."},
	}
}

func resourceFirewallPolicy() *schema.Resource {
	return &schema.Resource{
		Description:   "Manages one zone policy via the partial REST API, preserving unrelated configuration and policy order.",
		CreateContext: resourcePolicyApply,
		ReadContext:   resourcePolicyRead,
		UpdateContext: resourcePolicyApply,
		DeleteContext: resourcePolicyDelete,
		Importer: &schema.ResourceImporter{
			StateContext: schema.ImportStatePassthroughContext,
		},
		Schema: policySchema(),
	}
}

func stringList(v interface{}) []string {
	raw, _ := v.([]interface{})
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func policyFieldsFromData(d *schema.ResourceData) map[string]any {
	return map[string]any{
		"name":                     d.Get("name").(string),
		"from_zone":                d.Get("from_zone").(string),
		"to_zone":                  d.Get("to_zone").(string),
		"protocol":                 d.Get("protocol").(string),
		"destination_port":         d.Get("destination_port").(int),
		"application":              d.Get("application").(string),
		"dynamic_applications":     stringList(d.Get("dynamic_applications")),
		"source_address":           d.Get("source_address").(string),
		"source_address_book":      d.Get("source_address_book").(string),
		"source_address_refs":      stringList(d.Get("source_address_refs")),
		"destination_address":      d.Get("destination_address").(string),
		"destination_address_book": d.Get("destination_address_book").(string),
		"destination_address_refs": stringList(d.Get("destination_address_refs")),
		"description":              d.Get("description").(string),
		"scheduler_name":           d.Get("scheduler_name").(string),
		"log_session_init":         d.Get("log_session_init").(bool),
		"log_session_close":        d.Get("log_session_close").(bool),
		"action":                   d.Get("action").(string),
		"inspect":                  d.Get("inspect").(bool),
		"inactive":                 d.Get("inactive").(bool),
	}
}

func resourcePolicyApply(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*Client)
	from, to, name := d.Get("from_zone").(string), d.Get("to_zone").(string), d.Get("name").(string)
	res, err := client.PutPolicy(from, to, name, policyFieldsFromData(d), d.Get("comment").(string), d.Get("expected_hash").(string))
	if err != nil {
		return diag.FromErr(err)
	}
	d.SetId(from + "/" + to + "/" + name)
	_ = d.Set("hash", res.Hash)
	_ = d.Set("revision", res.Revision)
	return nil
}

func policyFieldString(p map[string]any, key string) string {
	if v, ok := p[key].(string); ok {
		return v
	}
	return ""
}

func policyFieldBool(p map[string]any, key string) bool {
	if v, ok := p[key].(bool); ok {
		return v
	}
	return false
}

func policyFieldInt(p map[string]any, key string) int {
	if v, ok := p[key].(float64); ok {
		return int(v)
	}
	if v, ok := p[key].(int); ok {
		return v
	}
	return 0
}

func policyFieldStrings(p map[string]any, key string) []string {
	raw, ok := p[key].([]any)
	if !ok {
		if rawStr, ok := p[key].([]string); ok {
			return rawStr
		}
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func resourcePolicyRead(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*Client)
	from, to, name := d.Get("from_zone").(string), d.Get("to_zone").(string), d.Get("name").(string)
	if from == "" || to == "" || name == "" {
		parts := strings.SplitN(d.Id(), "/", 3)
		if len(parts) == 3 {
			from, to, name = parts[0], parts[1], parts[2]
		}
	}
	res, err := client.GetPolicy(from, to, name)
	if err != nil {
		return diag.FromErr(err)
	}
	if !res.Exists || res.Policy == nil {
		d.SetId("")
		return nil
	}
	p := res.Policy
	_ = d.Set("name", name)
	_ = d.Set("from_zone", from)
	_ = d.Set("to_zone", to)
	_ = d.Set("protocol", policyFieldString(p, "protocol"))
	_ = d.Set("destination_port", policyFieldInt(p, "destination_port"))
	_ = d.Set("application", policyFieldString(p, "application"))
	_ = d.Set("dynamic_applications", policyFieldStrings(p, "dynamic_applications"))
	_ = d.Set("source_address", policyFieldString(p, "source_address"))
	_ = d.Set("source_address_book", policyFieldString(p, "source_address_book"))
	_ = d.Set("source_address_refs", policyFieldStrings(p, "source_address_refs"))
	_ = d.Set("destination_address", policyFieldString(p, "destination_address"))
	_ = d.Set("destination_address_book", policyFieldString(p, "destination_address_book"))
	_ = d.Set("destination_address_refs", policyFieldStrings(p, "destination_address_refs"))
	_ = d.Set("description", policyFieldString(p, "description"))
	_ = d.Set("scheduler_name", policyFieldString(p, "scheduler_name"))
	_ = d.Set("log_session_init", policyFieldBool(p, "log_session_init"))
	_ = d.Set("log_session_close", policyFieldBool(p, "log_session_close"))
	_ = d.Set("action", policyFieldString(p, "action"))
	_ = d.Set("inspect", policyFieldBool(p, "inspect"))
	_ = d.Set("inactive", policyFieldBool(p, "inactive"))
	_ = d.Set("hash", res.Hash)
	_ = d.Set("revision", res.Revision)
	d.SetId(from + "/" + to + "/" + name)
	return nil
}

func resourcePolicyDelete(ctx context.Context, d *schema.ResourceData, meta interface{}) diag.Diagnostics {
	client := meta.(*Client)
	from, to, name := d.Get("from_zone").(string), d.Get("to_zone").(string), d.Get("name").(string)
	if _, err := client.DeletePolicy(from, to, name, d.Get("comment").(string), d.Get("expected_hash").(string)); err != nil {
		return diag.FromErr(err)
	}
	d.SetId("")
	return nil
}
