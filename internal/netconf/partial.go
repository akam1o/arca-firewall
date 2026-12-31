package netconf

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"strings"

	"github.com/akam1o/arca-firewall/internal/config"
)

type xmlNode struct {
	Name     string
	Attrs    map[string]string
	Children []*xmlNode
	Text     string
}

func (n *xmlNode) attr(name string) string {
	if n == nil || n.Attrs == nil {
		return ""
	}
	return n.Attrs[name]
}

func parseXMLTree(data []byte) (*xmlNode, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	var stack []*xmlNode
	var root *xmlNode
	for {
		tok, err := dec.Token()
		if err != nil {
			if err.Error() == "EOF" {
				break
			}
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			node := &xmlNode{Name: t.Name.Local, Attrs: map[string]string{}}
			for _, a := range t.Attr {
				node.Attrs[a.Name.Local] = a.Value
			}
			if len(stack) > 0 {
				parent := stack[len(stack)-1]
				parent.Children = append(parent.Children, node)
			} else {
				root = node
			}
			stack = append(stack, node)
		case xml.CharData:
			if len(stack) > 0 {
				stack[len(stack)-1].Text += string(t)
			}
		case xml.EndElement:
			if len(stack) == 0 {
				return nil, fmt.Errorf("unexpected closing element %s", t.Name.Local)
			}
			stack = stack[:len(stack)-1]
		}
	}
	if root == nil {
		return nil, fmt.Errorf("empty XML document")
	}
	return root, nil
}

func (n *xmlNode) marshalXML() string {
	var b strings.Builder
	b.WriteString("<")
	b.WriteString(n.Name)
	for k, v := range n.Attrs {
		b.WriteString(" ")
		b.WriteString(k)
		b.WriteString(`="`)
		_ = xml.EscapeText(&b, []byte(v))
		b.WriteString(`"`)
	}
	b.WriteString(">")
	_ = xml.EscapeText(&b, []byte(n.Text))
	for _, ch := range n.Children {
		b.WriteString(ch.marshalXML())
	}
	b.WriteString("</")
	b.WriteString(n.Name)
	b.WriteString(">")
	return b.String()
}

func hasOperationAttr(n *xmlNode) bool {
	if n == nil {
		return false
	}
	if strings.TrimSpace(n.attr("operation")) != "" {
		return true
	}
	for _, ch := range n.Children {
		if hasOperationAttr(ch) {
			return true
		}
	}
	return false
}

// HasPartialOperations reports whether the XML config requests partial edit
// semantics through an operation attribute.
func HasPartialOperations(rawXML string) bool {
	root, err := parseXMLTree([]byte(rawXML))
	if err != nil {
		return false
	}
	return hasOperationAttr(root)
}

func normalizeOperation(op string) (string, error) {
	op = strings.ToLower(strings.TrimSpace(op))
	if op == "" {
		return "merge", nil
	}
	switch op {
	case "merge", "replace", "create", "delete", "remove", "none":
		return op, nil
	default:
		return "", fmt.Errorf("unsupported edit operation %q", op)
	}
}

func resolveOperation(n *xmlNode, inherited string) (string, error) {
	op := n.attr("operation")
	if strings.TrimSpace(op) == "" {
		op = inherited
	}
	return normalizeOperation(op)
}

func applyZones(out *config.Config, node *xmlNode, inherited string) error {
	op, err := resolveOperation(node, inherited)
	if err != nil {
		return err
	}
	if op == "delete" || op == "remove" {
		if len(node.Children) == 0 {
			if op == "delete" && len(out.Zones) == 0 {
				return fmt.Errorf("delete zones: no zones configured")
			}
			out.Zones = nil
			return nil
		}
		for _, ch := range node.Children {
			if ch.Name != "zone" {
				return fmt.Errorf("unsupported element <%s> in zones", ch.Name)
			}
			zone := strings.TrimSpace(ch.Text)
			if zone == "" {
				return fmt.Errorf("zone name is required")
			}
			childOp, err := resolveOperation(ch, op)
			if err != nil {
				return err
			}
			if err := deleteZone(out, zone, childOp); err != nil {
				return err
			}
		}
		return nil
	}
	if op == "create" && len(out.Zones) > 0 {
		return fmt.Errorf("conflict: zones already exist")
	}
	if op == "replace" {
		out.Zones = nil
	}
	for _, ch := range node.Children {
		if ch.Name != "zone" {
			return fmt.Errorf("unsupported element <%s> in zones", ch.Name)
		}
		zone := strings.TrimSpace(ch.Text)
		if zone == "" {
			return fmt.Errorf("zone name is required")
		}
		childOp, err := resolveOperation(ch, op)
		if err != nil {
			return err
		}
		exists := false
		for _, z := range out.Zones {
			if z == zone {
				exists = true
				break
			}
		}
		switch childOp {
		case "none":
			continue
		case "delete", "remove":
			if err := deleteZone(out, zone, childOp); err != nil {
				return err
			}
		case "create":
			if exists {
				return fmt.Errorf("conflict: zone %q already exists", zone)
			}
			out.Zones = append(out.Zones, zone)
		case "replace", "merge":
			if !exists {
				out.Zones = append(out.Zones, zone)
			}
		default:
			return fmt.Errorf("unsupported zone operation %q", childOp)
		}
	}
	return nil
}

func deleteZone(out *config.Config, zone, op string) error {
	for i, z := range out.Zones {
		if z == zone {
			out.Zones = append(out.Zones[:i], out.Zones[i+1:]...)
			return nil
		}
	}
	if op == "remove" {
		return nil
	}
	return fmt.Errorf("zone %q not found", zone)
}

func xmlInterfaceInfo(n *xmlNode) (name, zone string) {
	name = n.attr("name")
	zone = n.attr("zone")
	for _, ch := range n.Children {
		switch ch.Name {
		case "name":
			name = strings.TrimSpace(ch.Text)
		case "zone":
			zone = strings.TrimSpace(ch.Text)
		}
	}
	return name, zone
}

func applyInterfaces(out *config.Config, node *xmlNode, inherited string) error {
	op, err := resolveOperation(node, inherited)
	if err != nil {
		return err
	}
	if out.Interfaces == nil {
		out.Interfaces = map[string]string{}
	}
	if op == "delete" || op == "remove" {
		if len(node.Children) == 0 {
			if op == "delete" && len(out.Interfaces) == 0 {
				return fmt.Errorf("delete interfaces: no interfaces configured")
			}
			out.Interfaces = map[string]string{}
			return nil
		}
		for _, ch := range node.Children {
			if ch.Name != "interface" {
				return fmt.Errorf("unsupported element <%s> in interfaces", ch.Name)
			}
			name, _ := xmlInterfaceInfo(ch)
			if name == "" {
				return fmt.Errorf("interface name is required")
			}
			childOp, err := resolveOperation(ch, op)
			if err != nil {
				return err
			}
			if _, ok := out.Interfaces[name]; !ok {
				if childOp == "remove" {
					continue
				}
				return fmt.Errorf("interface %q not found", name)
			}
			delete(out.Interfaces, name)
		}
		return nil
	}
	if op == "create" && len(out.Interfaces) > 0 {
		return fmt.Errorf("conflict: interfaces already exist")
	}
	if op == "replace" {
		out.Interfaces = map[string]string{}
	}
	for _, ch := range node.Children {
		if ch.Name != "interface" {
			return fmt.Errorf("unsupported element <%s> in interfaces", ch.Name)
		}
		name, zone := xmlInterfaceInfo(ch)
		if name == "" || zone == "" {
			return fmt.Errorf("interface requires name and zone")
		}
		childOp, err := resolveOperation(ch, op)
		if err != nil {
			return err
		}
		_, exists := out.Interfaces[name]
		switch childOp {
		case "none":
			continue
		case "delete", "remove":
			if !exists {
				if childOp == "remove" {
					continue
				}
				return fmt.Errorf("interface %q not found", name)
			}
			delete(out.Interfaces, name)
		case "create":
			if exists {
				return fmt.Errorf("conflict: interface %q already exists", name)
			}
			out.Interfaces[name] = zone
		case "replace", "merge":
			out.Interfaces[name] = zone
		default:
			return fmt.Errorf("unsupported interface operation %q", childOp)
		}
	}
	return nil
}

func parseXMLPolicyNode(node *xmlNode) (XMLPolicy, error) {
	var xp XMLPolicy
	if err := xml.Unmarshal([]byte(node.marshalXML()), &xp); err != nil {
		return xp, fmt.Errorf("parse policy: %w", err)
	}
	if xp.Name == "" || xp.FromZone == "" || xp.ToZone == "" {
		return xp, fmt.Errorf("policy requires name, from-zone and to-zone")
	}
	return xp, nil
}

func applyPolicies(out *config.Config, node *xmlNode, inherited string) error {
	op, err := resolveOperation(node, inherited)
	if err != nil {
		return err
	}
	if op == "delete" || op == "remove" {
		if len(node.Children) == 0 {
			if op == "delete" && len(out.Policies) == 0 {
				return fmt.Errorf("delete policies: no policies configured")
			}
			out.Policies = nil
			return nil
		}
		for _, ch := range node.Children {
			if ch.Name != "policy" {
				return fmt.Errorf("unsupported element <%s> in policies", ch.Name)
			}
			xp, err := parseXMLPolicyNode(ch)
			if err != nil {
				return err
			}
			childOp, err := resolveOperation(ch, op)
			if err != nil {
				return err
			}
			key := xp.FromZone + "/" + xp.ToZone + "/" + xp.Name
			idx := -1
			for i, p := range out.Policies {
				if p.Key() == key {
					idx = i
					break
				}
			}
			if idx < 0 {
				if childOp == "remove" {
					continue
				}
				return fmt.Errorf("policy %q not found", key)
			}
			out.Policies = append(out.Policies[:idx], out.Policies[idx+1:]...)
		}
		return nil
	}
	if op == "create" && len(out.Policies) > 0 {
		return fmt.Errorf("conflict: policies already exist")
	}
	if op == "replace" {
		out.Policies = nil
	}
	for _, ch := range node.Children {
		if ch.Name != "policy" {
			return fmt.Errorf("unsupported element <%s> in policies", ch.Name)
		}
		xp, err := parseXMLPolicyNode(ch)
		if err != nil {
			return err
		}
		childOp, err := resolveOperation(ch, op)
		if err != nil {
			return err
		}
		p := configPolicyFromXML(xp)
		key := p.Key()
		idx := -1
		for i, existing := range out.Policies {
			if existing.Key() == key {
				idx = i
				break
			}
		}
		switch childOp {
		case "none":
			continue
		case "delete", "remove":
			if idx < 0 {
				if childOp == "remove" {
					continue
				}
				return fmt.Errorf("policy %q not found", key)
			}
			out.Policies = append(out.Policies[:idx], out.Policies[idx+1:]...)
		case "create":
			if idx >= 0 {
				return fmt.Errorf("conflict: policy %q already exists", key)
			}
			out.Policies = append(out.Policies, p)
		case "replace", "merge":
			if idx >= 0 {
				out.Policies[idx] = p
			} else {
				out.Policies = append(out.Policies, p)
			}
		default:
			return fmt.Errorf("unsupported policy operation %q", childOp)
		}
	}
	return nil
}

// ApplyPartialEdit applies a NETCONF partial edit-config document to base.
// Supported elements are hostname, zones, interfaces and policies; unrelated
// configuration is preserved. Operations are merge/replace/create/delete/
// remove/none, selected per element or via defaultOperation.
func ApplyPartialEdit(base config.Config, rawXML []byte, defaultOperation string) (config.Config, error) {
	root, err := parseXMLTree(rawXML)
	if err != nil {
		return config.Config{}, fmt.Errorf("parse config XML: %w", err)
	}
	if root.Name != "config" {
		return config.Config{}, fmt.Errorf("expected <config> element, got <%s>", root.Name)
	}
	rootOp := strings.ToLower(strings.TrimSpace(root.attr("operation")))
	if rootOp == "" {
		rootOp = strings.ToLower(strings.TrimSpace(defaultOperation))
	}
	if rootOp == "" {
		rootOp = "merge"
	}
	if _, err := normalizeOperation(rootOp); err != nil {
		return config.Config{}, err
	}
	out := base.Clone()
	out.EnsureDefaults()
	out.Normalize()
	for _, ch := range root.Children {
		switch ch.Name {
		case "hostname":
			op, err := resolveOperation(ch, rootOp)
			if err != nil {
				return config.Config{}, err
			}
			switch op {
			case "none":
			case "delete", "remove":
				out.Hostname = ""
			case "create":
				if out.Hostname != "" {
					return config.Config{}, fmt.Errorf("conflict: hostname already set")
				}
				out.Hostname = strings.TrimSpace(ch.Text)
			default:
				out.Hostname = strings.TrimSpace(ch.Text)
			}
		case "zones":
			if err := applyZones(&out, ch, rootOp); err != nil {
				return config.Config{}, err
			}
		case "interfaces":
			if err := applyInterfaces(&out, ch, rootOp); err != nil {
				return config.Config{}, err
			}
		case "policies":
			if err := applyPolicies(&out, ch, rootOp); err != nil {
				return config.Config{}, err
			}
		default:
			return config.Config{}, fmt.Errorf("partial edit-config: element <%s> is not supported", ch.Name)
		}
	}
	out.EnsureDefaults()
	out.Normalize()
	if err := out.Validate(); err != nil {
		return config.Config{}, fmt.Errorf("partial edit-config validation: %w", err)
	}
	return out, nil
}
