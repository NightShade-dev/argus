package rules

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"

	"gopkg.in/yaml.v3"

	"github.com/devitex-soft/argus/engine/internal/model"
)

// Правила Sigma (https://sigmahq.io) исполняются как есть, без конвертации: файл с
// logsource и без полей ARGUS (threshold, respond, …) компилируется в предикат над
// событием. Поддержаны условия (and/or/not, скобки, 1 of / all of) и модификаторы
// спецификации 2.1, кроме expand и модификаторов времени. То, что движок не может
// выполнить точно, — отказ этого правила (sigma_unsupported), а не приближение.

// ReasonSigma — причина отказа правила Sigma, которое движок не умеет исполнить.
const ReasonSigma = "sigma_unsupported"

// SigmaError — правило Sigma корректно как YAML, но не поддержано движком.
type SigmaError struct{ Err error }

func (e *SigmaError) Error() string { return "sigma: " + e.Err.Error() }
func (e *SigmaError) Unwrap() error { return e.Err }

// argusOnly — поля, по которым файл с logsource всё же правило ARGUS.
var argusOnly = []string{"analyst", "respond", "close_on", "close_match", "auto_close", "dedupe", "enrich"}
var argusOnlyDetection = []string{"threshold", "reset", "group_by", "group_by_previous"}

func isSigma(tree map[string]any) bool {
	if _, ok := tree["correlation"]; ok {
		return true
	}
	if a, _ := tree["action"].(string); a == "global" || a == "reset" || a == "repeat" { // сборник Sigma 1.x
		return true
	}
	if _, ok := tree["logsource"].(map[string]any); !ok {
		return false
	}
	for _, k := range argusOnly {
		if _, ok := tree[k]; ok {
			return false
		}
	}
	det, _ := tree["detection"].(map[string]any)
	for _, k := range argusOnlyDetection {
		if _, ok := det[k]; ok {
			return false
		}
	}
	// Имена с точкой (event.action, source.ip) есть и в ECS: правило ARGUS — только если
	// и сами блоки названы, как в его схеме.
	argus := false
	for name, block := range det {
		switch name {
		case "selection", "filter":
			argus = argus || argusFields(block)
		case "condition":
		default:
			return true
		}
	}
	return !argus
}

// argusFields — в блоке есть поля схемы ARGUS (src.ip, attrs.x, outcome): правило
// написано для ARGUS, а logsource в нём — пояснение.
func argusFields(block any) bool {
	switch x := block.(type) {
	case []any:
		for _, item := range x {
			if argusFields(item) {
				return true
			}
		}
	case map[string]any:
		for k := range x {
			name, _, _ := strings.Cut(k, "|")
			if name == "outcome" || strings.Contains(name, ".") && Getter(name) != nil {
				return true
			}
		}
	}
	return false
}

// looksSigma — формат файла. Карту с повтором ключа yaml не разбирает, поэтому такой
// файл узнаётся по дереву узлов: ошибка в правиле Sigma — отказ одного этого файла.
func looksSigma(raw []byte) bool {
	var tree map[string]any
	if yaml.Unmarshal(raw, &tree) == nil {
		return isSigma(tree)
	}
	var doc yaml.Node
	if yaml.Unmarshal(raw, &doc) != nil || len(doc.Content) == 0 {
		return false
	}
	tree, _ = nodeTree(doc.Content[0], 0).(map[string]any)
	return isSigma(tree)
}

func nodeTree(n *yaml.Node, depth int) any {
	if depth > 4 {
		return nil
	}
	switch n.Kind {
	case yaml.MappingNode:
		m := make(map[string]any, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			m[n.Content[i].Value] = nodeTree(n.Content[i+1], depth+1)
		}
		return m
	case yaml.SequenceNode:
		l := make([]any, 0, len(n.Content))
		for _, c := range n.Content {
			l = append(l, nodeTree(c, depth+1))
		}
		return l
	}
	return n.Value
}

type sigmaDoc struct {
	Title     string         `yaml:"title"`
	ID        string         `yaml:"id"`
	Level     string         `yaml:"level"`
	Tags      []string       `yaml:"tags"`
	Detection map[string]any `yaml:"detection"`
	Logsource struct {
		Category string `yaml:"category"`
		Product  string `yaml:"product"`
		Service  string `yaml:"service"`
	} `yaml:"logsource"`
	Correlation any `yaml:"correlation"`
}

func loadSigma(raw []byte) (*Rule, error) {
	var d sigmaDoc
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&d); err != nil {
		return nil, &SigmaError{err}
	}
	// Второй документ — correlation или вариант правила: без него первый значил бы другое.
	for {
		var next yaml.Node
		err := dec.Decode(&next)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, &SigmaError{err}
		}
		if len(next.Content) > 0 && next.Content[0].Tag != "!!null" {
			return nil, &SigmaError{errors.New("несколько документов в одном файле не поддержаны")}
		}
	}
	r, err := compileSigma(&d)
	if err != nil {
		return nil, &SigmaError{err}
	}
	return r, nil
}

func compileSigma(d *sigmaDoc) (*Rule, error) {
	if d.Correlation != nil {
		return nil, errors.New("правила correlation не поддержаны — используйте detection.threshold ARGUS")
	}
	if d.ID == "" || d.Title == "" {
		return nil, errors.New("нужны id и title")
	}
	level := strings.ToLower(d.Level)
	switch level {
	case "", "informational":
		level = "low"
	case "low", "medium", "high", "critical":
	default:
		return nil, fmt.Errorf("level %q неизвестен", d.Level)
	}
	category, product, service := strings.ToLower(d.Logsource.Category), strings.ToLower(d.Logsource.Product), strings.ToLower(d.Logsource.Service)
	if category == "" && product == "" && service == "" {
		return nil, errors.New("пустой logsource: правило проверялось бы на всех событиях")
	}
	named := map[string]sigmaMatcher{}
	var cond string
	for name, v := range d.Detection {
		switch name {
		case "condition":
			s, ok := v.(string)
			if !ok {
				return nil, errors.New("condition: ожидалась одна строка")
			}
			cond = s
			continue
		case "timeframe":
			return nil, errors.New("timeframe не поддержан — используйте detection.threshold ARGUS")
		}
		m, err := sigmaSearch(v)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		named[name] = m
	}
	match, err := parseCondition(cond, named)
	if err != nil {
		return nil, fmt.Errorf("condition: %w", err)
	}
	r := &Rule{Title: d.Title, ID: d.ID, Level: level, Tags: d.Tags, Sigma: true}
	r.Detection.Condition = cond
	r.Detection.GroupBy = "node"
	switch category {
	case "webserver":
		r.Detection.GroupBy = "http.client_ip, node"
	case "proxy": // Squid: http.client_ip есть только у HTTP-событий
		r.Detection.GroupBy = "src.ip, node"
	}
	r.Analyst.Profile = "on-prem-strict" // как у поставляемых: события хоста не уходят в облако
	r.sigma = &sigmaRule{key: category + "\x00" + product + "\x00" + service, source: sigmaSource(category, product, service), match: match}
	return r, nil
}

/* ===== logsource ===== */

const sysmonChannel = "microsoft-windows-sysmon/operational"

// sysmonIDs — категория Sigma → события Sysmon (Windows и Linux).
var sysmonIDs = map[string][]string{
	"process_creation": {"1"}, "file_change": {"2"}, "network_connection": {"3"}, "sysmon_status": {"4", "16"},
	"process_termination": {"5"}, "driver_load": {"6"}, "image_load": {"7"}, "create_remote_thread": {"8"},
	"raw_access_thread": {"9"}, "process_access": {"10"}, "file_event": {"11"}, "registry_event": {"12", "13", "14"},
	"registry_add": {"12"}, "registry_delete": {"12"}, "registry_set": {"13"}, "registry_rename": {"14"},
	"create_stream_hash": {"15"}, "pipe_created": {"17", "18"}, "wmi_event": {"19", "20", "21"}, "dns_query": {"22"},
	"file_delete": {"23", "26"}, "clipboard_capture": {"24"}, "process_tampering": {"25"},
	"file_block_executable": {"27"}, "file_block_shredding": {"28"}, "file_executable_detected": {"29"}, "sysmon_error": {"255"},
}

// winChannels — service Sigma → журналы Windows (Channel), как в конфигурации pySigma.
var winChannels = map[string][]string{
	"security": {"security"}, "system": {"system"}, "application": {"application"}, "sysmon": {sysmonChannel},
	"powershell":                           {"microsoft-windows-powershell/operational", "powershellcore/operational"},
	"powershell-classic":                   {"windows powershell"},
	"windefend":                            {"microsoft-windows-windows defender/operational"},
	"taskscheduler":                        {"microsoft-windows-taskscheduler/operational"},
	"wmi":                                  {"microsoft-windows-wmi-activity/operational"},
	"dns-server":                           {"dns server"},
	"dns-server-analytic":                  {"microsoft-windows-dns-server/analytical"},
	"dns-client":                           {"microsoft-windows-dns client events/operational"},
	"driver-framework":                     {"microsoft-windows-driverframeworks-usermode/operational"},
	"firewall-as":                          {"microsoft-windows-windows firewall with advanced security/firewall"},
	"bits-client":                          {"microsoft-windows-bits-client/operational"},
	"ntlm":                                 {"microsoft-windows-ntlm/operational"},
	"applocker":                            {"microsoft-windows-applocker/exe and dll", "microsoft-windows-applocker/msi and script", "microsoft-windows-applocker/packaged app-deployment", "microsoft-windows-applocker/packaged app-execution"},
	"codeintegrity-operational":            {"microsoft-windows-codeintegrity/operational"},
	"appxdeployment-server":                {"microsoft-windows-appxdeploymentserver/operational"},
	"appxpackaging-om":                     {"microsoft-windows-appxpackaging/operational"},
	"appmodel-runtime":                     {"microsoft-windows-appmodel-runtime/admin"},
	"msexchange-management":                {"msexchange management"},
	"printservice-admin":                   {"microsoft-windows-printservice/admin"},
	"printservice-operational":             {"microsoft-windows-printservice/operational"},
	"smbclient-security":                   {"microsoft-windows-smbclient/security"},
	"smbclient-connectivity":               {"microsoft-windows-smbclient/connectivity"},
	"smbserver-connectivity":               {"microsoft-windows-smbserver/connectivity"},
	"terminalservices-localsessionmanager": {"microsoft-windows-terminalservices-localsessionmanager/operational"},
	"security-mitigations":                 {"microsoft-windows-security-mitigations/kernel mode", "microsoft-windows-security-mitigations/user mode"},
	"ldap":                                 {"microsoft-windows-ldap-client/debug"},
	"openssh":                              {"openssh/operational"},
	"shell-core":                           {"microsoft-windows-shell-core/operational"},
	"lsa-server":                           {"microsoft-windows-lsa/operational"},
	"vhdmp":                                {"microsoft-windows-vhdmp/operational"},
	"diagnosis-scripted":                   {"microsoft-windows-diagnosis-scripted/operational"},
	"capi2":                                {"microsoft-windows-capi2/operational"},
	"certificateservicesclient-lifecycle-system": {"microsoft-windows-certificateservicesclient-lifecycle-system/operational"},
	"microsoft-servicebus-client":                {"microsoft-servicebus-client/operational", "microsoft-servicebus-client/admin"},
}

// sigmaSource — событие относится к logsource правила. Источник может назвать себя
// сам (attrs.category / attrs.service с именами Sigma), остальное выводится: журнал и
// номер события Windows, HTTP-события коллектора, product службы Linux. Сначала
// дешёвая проверка колонки product: тысячи правил Windows отбрасывают NetFlow
// одним сравнением строк.
func sigmaSource(category, product, service string) matcher {
	return func(e *model.Event) bool {
		if product != "" && !strings.EqualFold(e.Product, product) {
			// Службы Linux в журнале ARGUS: product — сама служба (sshd, sudo).
			return product == "linux" && category == "" && service != "" && strings.EqualFold(e.Product, service)
		}
		if category != "" && !sigmaCategory(e, category, product) {
			return false
		}
		if service == "" || strings.EqualFold(e.Attrs["service"], service) {
			return true
		}
		if product == "windows" {
			ch := e.Attrs["Channel"]
			for _, c := range winChannels[service] {
				if strings.EqualFold(ch, c) {
					return true
				}
			}
			return false
		}
		return product == "" && strings.EqualFold(e.Product, service)
	}
}

func sigmaCategory(e *model.Event, category, product string) bool {
	if c := e.Attrs["category"]; c != "" && strings.EqualFold(c, category) {
		return true
	}
	switch category {
	case "webserver":
		return httpAction(e.Action)
	case "proxy":
		// Исходящий веб-прокси (Squid): обратный прокси — это webserver.
		return e.Product == "squid" || strings.EqualFold(e.SourceClass, "proxy") && !httpAction(e.Action)
	case "firewall":
		return e.SourceClass == "ngfw" && e.Product != "squid"
	}
	id := e.Attrs["EventID"]
	if id == "" {
		return false
	}
	ch := strings.ToLower(e.Attrs["Channel"])
	if ch == sysmonChannel || ch == "linux-sysmon/operational" {
		for _, want := range sysmonIDs[category] {
			if id == want {
				return registryOp(category, e.Attrs["EventType"])
			}
		}
		return false
	}
	if product != "windows" {
		return false
	}
	switch category {
	case "process_creation":
		return ch == "security" && id == "4688"
	case "ps_module":
		return id == "4103" && isPowerShell(ch)
	case "ps_script":
		return id == "4104" && isPowerShell(ch)
	case "ps_classic_start":
		return id == "400" && ch == "windows powershell"
	case "ps_classic_provider_start":
		return id == "600" && ch == "windows powershell"
	}
	return false
}

func isPowerShell(ch string) bool {
	return ch == "microsoft-windows-powershell/operational" || ch == "powershellcore/operational"
}

// registryOp — событие 12 Sysmon общее для создания и удаления, различает EventType.
func registryOp(category, eventType string) bool {
	switch category {
	case "registry_add":
		return eventType == "" || strings.HasPrefix(eventType, "Create")
	case "registry_delete":
		return strings.HasPrefix(eventType, "Delete")
	}
	return true
}

/* ===== поля ===== */

// sigmaAlias — где искать поле Sigma, если в attrs его под этим именем нет:
// attrs 4688 или колонка схемы ARGUS.
var sigmaAlias = map[string][]string{
	"Image":           {"attrs.NewProcessName"},
	"ParentImage":     {"attrs.ParentProcessName"},
	"CommandLine":     {"attrs.ProcessCommandLine"},
	"User":            {"actor.name"},
	"Computer":        {"node"},
	"ComputerName":    {"node"},
	"SourceIp":        {"src.ip"},
	"SourcePort":      {"src.port"},
	"DestinationIp":   {"dst.ip"},
	"DestinationPort": {"dst.port"},
	"src_ip":          {"src.ip"},
	"src_port":        {"src.port"},
	"dst_ip":          {"dst.ip"},
	"dst_port":        {"dst.port"},
	"c-ip":            {"src.ip"},
	"cs-username":     {"actor.name"},
	"cs-method":       {"attrs.method"},
	"cs-user-agent":   {"attrs.user_agent"},
	"c-useragent":     {"attrs.user_agent"},
	"cs-referer":      {"attrs.referer"},
	"sc-status":       {"attrs.status"},
	"cs-host":         {"attrs.host"},
	"action":          {"action"},
	"c-uri":           {sigmaURIField},
	"cs-uri":          {sigmaURIField},
	"cs-uri-query":    {sigmaURIField}, // в правилах webserver это путь вместе со строкой запроса
	"cs-uri-stem":     {"http.path"},
	"eventSource":     {"attrs.eventSource"},
}

const sigmaURIField = "sigma.uri"

// sigmaURI — путь со строкой запроса. object у HTTP-событий — «узел/путь» или
// «МЕТОД /путь», правила же сравнивают адрес с начала; у Squid адрес остаётся целым.
func sigmaURI(e *model.Event) string {
	if !httpAction(e.Action) {
		return e.Object
	}
	target := strings.TrimSpace(e.Object)
	if method, rest, ok := strings.Cut(target, " "); ok && !strings.Contains(method, "/") {
		target = strings.TrimSpace(rest)
	}
	if strings.HasPrefix(target, "/") {
		return target
	}
	host := target
	if end := strings.IndexAny(host, "?#"); end >= 0 {
		host = host[:end]
	}
	start := 0
	if i := strings.Index(host, "://"); i >= 0 {
		start = i + 3
	}
	if i := strings.IndexByte(host[start:], '/'); i >= 0 {
		return target[start+i:]
	}
	return target
}

type fieldGetter func(*model.Event) (string, bool)

// sigmaRule — скомпилированное правило Sigma. key — logsource: у правил с одним key
// принадлежность события источнику проверяется один раз (SigmaSet).
type sigmaRule struct {
	key    string
	source matcher
	match  sigmaMatcher
}

type sigmaMatcher func(*sigmaView) bool

// sigmaVal — значение поля события и его формы для сравнения, вычисленные один раз
// на событие: тысячи правил смотрят одни и те же CommandLine и Image.
type sigmaVal struct {
	raw, low, dash string
	ok, hasDash    bool
}

type sigmaView struct {
	e      *model.Event
	fields map[string]*sigmaVal
	text   []string // тексты для ключевых слов, в нижнем регистре
}

type sigmaField struct {
	name string
	get  fieldGetter
}

func (e *sigmaView) val(f *sigmaField) *sigmaVal {
	if v := e.fields[f.name]; v != nil {
		return v
	}
	raw, ok := f.get(e.e)
	v := &sigmaVal{raw: raw, low: strings.ToLower(raw), ok: ok}
	if e.fields == nil {
		e.fields = make(map[string]*sigmaVal, 8)
	}
	e.fields[f.name] = v
	return v
}

// dashed — значение для windash (dashes) в нижнем регистре.
func (v *sigmaVal) dashed() string {
	if !v.hasDash {
		v.dash, v.hasDash = dashes.Replace(v.low), true
	}
	return v.dash
}

func (e *sigmaView) texts() []string {
	if e.text == nil {
		// Не Raw: живой движок его не читает, replay дал бы другой ответ.
		e.text = append(make([]string, 0, len(e.e.Attrs)+1), strings.ToLower(e.e.Object))
		for _, a := range e.e.Attrs {
			e.text = append(e.text, strings.ToLower(a))
		}
	}
	return e.text
}

// SigmaSet — правила Sigma набора, сгруппированные по logsource: событие сверяется с
// каждым источником один раз, а с правилами — только своих источников.
type SigmaSet struct{ groups []sigmaGroup }

type sigmaGroup struct {
	source matcher
	rules  []*Rule
}

// NewSigmaSet — nil, если правил Sigma в наборе нет (методы nil работают).
func NewSigmaSet(rs []*Rule) *SigmaSet {
	idx := map[string]int{}
	var s *SigmaSet
	for _, r := range rs {
		if r.sigma == nil {
			continue
		}
		if s == nil {
			s = &SigmaSet{}
		}
		i, ok := idx[r.sigma.key]
		if !ok {
			i = len(s.groups)
			idx[r.sigma.key] = i
			s.groups = append(s.groups, sigmaGroup{source: r.sigma.source})
		}
		s.groups[i].rules = append(s.groups[i].rules, r)
	}
	return s
}

// Any — событие проходит хотя бы одно правило набора.
func (s *SigmaSet) Any(e *model.Event) bool {
	if s == nil {
		return false
	}
	v := &sigmaView{e: e}
	for i := range s.groups {
		if g := &s.groups[i]; g.source(e) {
			for _, r := range g.rules {
				if r.sigma.match(v) {
					return true
				}
			}
		}
	}
	return false
}

// Matched — события каждого правила Sigma в порядке events; правил без событий нет.
func (s *SigmaSet) Matched(events []*model.Event) map[*Rule][]*model.Event {
	if s == nil {
		return nil
	}
	out := map[*Rule][]*model.Event{}
	for _, e := range events {
		v := &sigmaView{e: e}
		for i := range s.groups {
			if g := &s.groups[i]; g.source(e) {
				for _, r := range g.rules {
					if r.sigma.match(v) {
						out[r] = append(out[r], e)
					}
				}
			}
		}
	}
	return out
}

func newSigmaField(name string) (*sigmaField, error) {
	alias := sigmaAlias[name]
	gets := make([]func(*model.Event) string, 0, len(alias))
	for _, a := range alias {
		g := Getter(a)
		if a == sigmaURIField {
			g = sigmaURI
		}
		if g == nil {
			return nil, fmt.Errorf("неизвестное поле %q", a)
		}
		gets = append(gets, g)
	}
	port := strings.HasSuffix(strings.ToLower(name), "port")
	return &sigmaField{name: name, get: func(e *model.Event) (string, bool) {
		if v, ok := e.Attrs[name]; ok {
			return v, true
		}
		for _, g := range gets {
			if v := g(e); v != "" && (!port || v != "0") {
				return v, true
			}
		}
		return "", false
	}}, nil
}

/* ===== selection ===== */

func anyOf(ms []sigmaMatcher) sigmaMatcher {
	if len(ms) == 1 {
		return ms[0]
	}
	return func(e *sigmaView) bool {
		for _, m := range ms {
			if m(e) {
				return true
			}
		}
		return false
	}
}

func allOf(ms []sigmaMatcher) sigmaMatcher {
	if len(ms) == 1 {
		return ms[0]
	}
	return func(e *sigmaView) bool {
		for _, m := range ms {
			if !m(e) {
				return false
			}
		}
		return true
	}
}

// sigmaSearch — именованный блок detection: карта (AND полей), список карт (OR) или
// список ключевых слов (OR по тексту события).
func sigmaSearch(v any) (sigmaMatcher, error) {
	switch x := v.(type) {
	case map[string]any:
		return sigmaMap(x)
	case []any:
		if len(x) == 0 {
			return nil, errors.New("пустой список")
		}
		ms := make([]sigmaMatcher, 0, len(x))
		for _, item := range x {
			var m sigmaMatcher
			var err error
			if mm, ok := item.(map[string]any); ok {
				m, err = sigmaMap(mm)
			} else {
				m, err = keyword(item)
			}
			if err != nil {
				return nil, err
			}
			ms = append(ms, m)
		}
		return anyOf(ms), nil
	case nil:
		return nil, errors.New("пустой блок")
	default:
		return keyword(x)
	}
}

func sigmaMap(m map[string]any) (sigmaMatcher, error) {
	if len(m) == 0 {
		return nil, errors.New("пустая карта")
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	ms := make([]sigmaMatcher, 0, len(keys))
	for _, k := range keys {
		mt, err := sigmaItem(k, m[k])
		if err != nil {
			return nil, fmt.Errorf("%s: %w", k, err)
		}
		ms = append(ms, mt)
	}
	return allOf(ms), nil
}

// sigmaScalar — значение текстом; дата без кавычек или карта сравнивалась бы не с тем.
func sigmaScalar(v any) (string, error) {
	switch v.(type) {
	case string, bool, int, int64, uint64, float64:
		return fmt.Sprint(v), nil
	}
	return "", fmt.Errorf("значение типа %T не поддержано — возьмите его в кавычки", v)
}

func keyword(v any) (sigmaMatcher, error) {
	s, err := sigmaScalar(v)
	if err != nil {
		return nil, err
	}
	f := patternMatcher("contains", strings.ToLower(s))
	return func(e *sigmaView) bool {
		for _, t := range e.texts() {
			if f(t) {
				return true
			}
		}
		return false
	}, nil
}

func sigmaItem(key string, v any) (sigmaMatcher, error) {
	parts := strings.Split(key, "|")
	name, mods := parts[0], parts[1:]
	values, ok := v.([]any)
	if !ok {
		values = []any{v}
	}
	if len(values) == 0 {
		return nil, errors.New("пустой список значений")
	}
	has := map[string]bool{}
	op := "" // startswith | endswith | contains | re | cidr | lt … | exists | fieldref
	var encode []string
	for _, m := range mods {
		switch m {
		case "all", "cased", "windash", "neq", "i", "m", "s":
			has[m] = true
		case "wide", "utf16le", "utf16be", "utf16", "base64", "base64offset":
			encode = append(encode, m)
		case "contains", "startswith", "endswith", "re", "cidr", "lt", "lte", "gt", "gte", "exists", "fieldref":
			if op != "" {
				return nil, fmt.Errorf("модификаторы %s и %s вместе не поддержаны", op, m)
			}
			op = m
		default:
			return nil, fmt.Errorf("модификатор %q не поддержан", m)
		}
	}
	if op != "re" && (has["i"] || has["m"] || has["s"]) {
		return nil, errors.New("i, m, s — только после re")
	}
	switch op {
	case "re", "cidr", "lt", "lte", "gt", "gte", "exists", "fieldref":
		if len(encode) > 0 || has["cased"] || has["windash"] {
			return nil, fmt.Errorf("%s с cased, windash или кодированием не поддержан", op)
		}
	}
	if name == "" { // '|all': [слова] — ключевые слова, все сразу
		if op != "" || len(encode) > 0 || !has["all"] {
			return nil, errors.New("пустое имя поля")
		}
		ms := make([]sigmaMatcher, 0, len(values))
		for _, val := range values {
			m, err := keyword(val)
			if err != nil {
				return nil, err
			}
			ms = append(ms, m)
		}
		return allOf(ms), nil
	}
	get, err := newSigmaField(name)
	if err != nil {
		return nil, err
	}
	ms := make([]sigmaMatcher, 0, len(values))
	for _, val := range values {
		m, err := sigmaTest(get, op, has, encode, val)
		if err != nil {
			return nil, err
		}
		ms = append(ms, m)
	}
	out := anyOf(ms)
	if has["all"] {
		out = allOf(ms)
	}
	if has["neq"] {
		return func(e *sigmaView) bool { return !out(e) }, nil
	}
	return out, nil
}

func sigmaTest(get *sigmaField, op string, has map[string]bool, encode []string, val any) (sigmaMatcher, error) {
	on := func(f func(string) bool) sigmaMatcher {
		return func(e *sigmaView) bool {
			v := e.val(get)
			return v.ok && f(v.raw)
		}
	}
	if val == nil {
		if op != "" || len(encode) > 0 {
			return nil, errors.New("null с модификатором")
		}
		return func(e *sigmaView) bool { return e.val(get).raw == "" }, nil
	}
	if _, nested := val.(map[string]any); nested {
		return nil, errors.New("вложенная карта вместо значения")
	}
	s, err := sigmaScalar(val)
	if err != nil {
		return nil, err
	}
	switch op {
	case "exists":
		want, ok := val.(bool)
		if !ok {
			return nil, errors.New("exists: ожидалось true или false")
		}
		return func(e *sigmaView) bool { return e.val(get).ok == want }, nil
	case "fieldref":
		other, err := newSigmaField(s)
		if err != nil {
			return nil, err
		}
		return func(e *sigmaView) bool {
			a, b := e.val(get), e.val(other)
			return a.ok && b.ok && a.low == b.low
		}, nil
	case "cidr":
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, err
		}
		return on(func(v string) bool {
			a, err := netip.ParseAddr(strings.TrimSpace(v))
			return err == nil && p.Contains(a.WithZone("").Unmap())
		}), nil
	case "lt", "lte", "gt", "gte":
		f, err := valueMatcher(op, s)
		if err != nil {
			return nil, err
		}
		return on(f), nil
	case "re":
		flags := ""
		for _, f := range []string{"i", "m", "s"} {
			if has[f] {
				flags += f
			}
		}
		if flags != "" {
			s = "(?" + flags + ")" + s
		}
		re, err := regexp.Compile(s)
		if err != nil { // RE2: без lookaround и обратных ссылок
			return nil, err
		}
		return on(re.MatchString), nil
	}
	if s == "" && op == "" && len(encode) == 0 {
		return func(e *sigmaView) bool { return e.val(get).raw == "" }, nil
	}
	variants := []string{s}
	cased := has["cased"]
	if len(encode) > 0 {
		var err error
		if variants, cased, err = encodeValue(s, encode, cased); err != nil {
			return nil, err
		}
	}
	fs := make([]func(string) bool, 0, len(variants))
	for _, p := range variants {
		if !cased {
			p = strings.ToLower(p)
		}
		if has["windash"] {
			p = dashes.Replace(p)
		}
		fs = append(fs, patternMatcher(op, p))
	}
	form := func(v *sigmaVal) string { return v.low }
	switch {
	case cased && has["windash"]:
		form = func(v *sigmaVal) string { return dashes.Replace(v.raw) }
	case cased:
		form = func(v *sigmaVal) string { return v.raw }
	case has["windash"]:
		form = (*sigmaVal).dashed
	}
	return func(e *sigmaView) bool {
		v := e.val(get)
		if !v.ok {
			return false
		}
		str := form(v)
		for _, f := range fs {
			if f(str) {
				return true
			}
		}
		return false
	}, nil
}

// dashes — windash: «все перестановки» дефиса, слэша и типографских тире равны
// сравнению, где и образец, и значение приведены к одному знаку.
var dashes = strings.NewReplacer("/", "-", "–", "-", "—", "-", "―", "-")

func encodeValue(s string, mods []string, cased bool) ([]string, bool, error) {
	parts, _ := splitPattern(s)
	if len(parts) != 1 {
		return nil, false, errors.New("шаблон * или ? в кодируемом значении")
	}
	out := []string{parts[0]}
	for i, m := range mods {
		if i > 0 && strings.HasPrefix(mods[i-1], "base64") {
			return nil, false, fmt.Errorf("%s после %s", m, mods[i-1])
		}
		switch m {
		case "wide", "utf16le", "utf16be", "utf16":
			var b []byte
			if m == "utf16" {
				b = append(b, 0xff, 0xfe)
			}
			for _, u := range utf16.Encode([]rune(out[0])) {
				if m == "utf16be" {
					b = append(b, byte(u>>8), byte(u))
				} else {
					b = append(b, byte(u), byte(u>>8))
				}
			}
			out = []string{string(b)}
		case "base64":
			out = []string{base64.StdEncoding.EncodeToString([]byte(out[0]))}
			cased = true
		case "base64offset":
			// Три сдвига; крайние символы зависят от соседних байтов и отбрасываются.
			var v []string
			for off := 0; off < 3; off++ {
				enc := base64.StdEncoding.EncodeToString(append(make([]byte, off), out[0]...))
				start, end := []int{0, 2, 3}[off], len(enc)
				if tail := (len(out[0]) + off) % 3; tail > 0 {
					end -= 4 - tail
				}
				if start < end {
					v = append(v, enc[start:end])
				}
			}
			if len(v) == 0 {
				return nil, false, errors.New("base64offset: слишком короткое значение")
			}
			out, cased = v, true
		}
	}
	for i := range out {
		out[i] = escapePattern(out[i])
	}
	return out, cased, nil
}

/* ===== шаблоны * и ? ===== */

var patternEscaper = strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`)

func escapePattern(s string) string { return patternEscaper.Replace(s) }

// splitPattern — литералы между шаблонами и сами шаблоны (len(lits) = len(wild)+1).
// Обратный слэш экранирует только *, ? и себя; перед остальным он обычный символ.
func splitPattern(p string) (lits []string, wild []byte) {
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch {
		case c == '\\' && i+1 < len(p) && (p[i+1] == '*' || p[i+1] == '?' || p[i+1] == '\\'):
			i++
			b.WriteByte(p[i])
		case c == '*' || c == '?':
			lits, wild = append(lits, b.String()), append(wild, c)
			b.Reset()
		default:
			b.WriteByte(c)
		}
	}
	return append(lits, b.String()), wild
}

// patternMatcher — образец как целое значение (op пуст) или с шаблоном по краям.
// Края добавляются к разобранному образцу, а не к строке: «\Temp\» + «*» стало бы
// экранированной звёздочкой. Регистр образца и значения приводит вызывающий.
func patternMatcher(op, p string) func(string) bool {
	lits, wild := splitPattern(p)
	if op == "contains" || op == "endswith" {
		lits, wild = append([]string{""}, lits...), append([]byte{'*'}, wild...)
	}
	if op == "contains" || op == "startswith" {
		lits, wild = append(lits, ""), append(wild, '*')
	}
	switch w := string(wild); {
	case w == "":
		return func(s string) bool { return s == lits[0] }
	case w == "*" && lits[1] == "":
		return func(s string) bool { return strings.HasPrefix(s, lits[0]) }
	case w == "*" && lits[0] == "":
		return func(s string) bool { return strings.HasSuffix(s, lits[1]) }
	case w == "**" && lits[0] == "" && lits[2] == "":
		return func(s string) bool { return strings.Contains(s, lits[1]) }
	}
	var b strings.Builder
	b.WriteString(`(?s)\A`)
	for i, l := range lits {
		b.WriteString(regexp.QuoteMeta(l))
		if i < len(wild) {
			b.WriteString(map[byte]string{'*': ".*", '?': "."}[wild[i]])
		}
	}
	b.WriteString(`\z`)
	return regexp.MustCompile(b.String()).MatchString
}

/* ===== condition ===== */

var condToken = regexp.MustCompile(`\(|\)|[^\s()]+`)

type condParser struct {
	toks  []string
	named map[string]sigmaMatcher
	depth int
}

func parseCondition(s string, named map[string]sigmaMatcher) (sigmaMatcher, error) {
	if strings.TrimSpace(s) == "" {
		return nil, errors.New("пусто")
	}
	if strings.Contains(s, "|") {
		return nil, errors.New("агрегации «| count()» не поддержаны — используйте detection.threshold ARGUS")
	}
	p := &condParser{toks: condToken.FindAllString(s, -1), named: named}
	m, err := p.or()
	if err != nil {
		return nil, err
	}
	if len(p.toks) > 0 {
		return nil, fmt.Errorf("лишнее %q", p.toks[0])
	}
	return m, nil
}

func (p *condParser) peek() string {
	if len(p.toks) == 0 {
		return ""
	}
	return p.toks[0]
}

func (p *condParser) next() string {
	t := p.peek()
	if t != "" {
		p.toks = p.toks[1:]
	}
	return t
}

func (p *condParser) or() (sigmaMatcher, error)  { return p.chain("or", p.and, anyOf) }
func (p *condParser) and() (sigmaMatcher, error) { return p.chain("and", p.unary, allOf) }

func (p *condParser) chain(op string, sub func() (sigmaMatcher, error), join func([]sigmaMatcher) sigmaMatcher) (sigmaMatcher, error) {
	var ms []sigmaMatcher
	for {
		m, err := sub()
		if err != nil {
			return nil, err
		}
		ms = append(ms, m)
		if !strings.EqualFold(p.peek(), op) {
			return join(ms), nil
		}
		p.next()
	}
}

func (p *condParser) unary() (sigmaMatcher, error) {
	if p.depth++; p.depth > 100 {
		return nil, errors.New("слишком глубокая вложенность")
	}
	defer func() { p.depth-- }()
	t := p.next()
	switch strings.ToLower(t) {
	case "":
		return nil, errors.New("обрывается")
	case "not":
		m, err := p.unary()
		if err != nil {
			return nil, err
		}
		return func(e *sigmaView) bool { return !m(e) }, nil
	case "(":
		m, err := p.or()
		if err != nil {
			return nil, err
		}
		if p.next() != ")" {
			return nil, errors.New("нет закрывающей скобки")
		}
		return m, nil
	}
	if len(p.toks) > 0 && strings.EqualFold(p.peek(), "of") {
		p.next()
		return p.quantifier(t, p.next())
	}
	m, ok := p.named[t]
	if !ok {
		return nil, fmt.Errorf("блок %q не найден", t)
	}
	return m, nil
}

func (p *condParser) quantifier(count, pattern string) (sigmaMatcher, error) {
	var names []string
	for n := range p.named {
		if pattern == "them" {
			if !strings.HasPrefix(n, "_") {
				names = append(names, n)
			}
		} else if ok, err := path.Match(pattern, n); err != nil {
			return nil, err
		} else if ok {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("под %q нет ни одного блока", pattern)
	}
	sort.Strings(names)
	ms := make([]sigmaMatcher, len(names))
	for i, n := range names {
		ms[i] = p.named[n]
	}
	if strings.EqualFold(count, "all") {
		return allOf(ms), nil
	}
	n, err := strconv.Atoi(count)
	if err != nil || n < 1 {
		return nil, fmt.Errorf("%q of: ожидалось число или all", count)
	}
	if n == 1 {
		return anyOf(ms), nil
	}
	return func(e *sigmaView) bool {
		hit := 0
		for _, m := range ms {
			if m(e) {
				if hit++; hit >= n {
					return true
				}
			}
		}
		return false
	}, nil
}
