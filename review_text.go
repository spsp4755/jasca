package main

import (
	"bytes"
	"net/url"
	"path"
	"regexp"
	"strings"
)

var remoteURL = regexp.MustCompile(`(?i)(?:https?|wss?)://[^\s"'<>\x60)]+|//[a-z0-9.-]+\.[a-z]{2,}[^\s"'<>\x60)]*`)
var connection = regexp.MustCompile(`(?i)\b(update[_-]?(url|check)|checkforupdates|telemetry|analytics|sendbeacon|autoUpdater|websocket|http\.(get|post)|axios|fetch|curl|wget|requests\.|invoke-webrequest|invoke-restmethod|git clone|add\s+https|download|cdn|src\s*=|href\s*=|url\(|@import|endpoint|registry|server_url|remote_url)`)
var updates = regexp.MustCompile(`(?i)\b(autoUpdater|checkForUpdates|check_for_updates|update[_-]?url|update[_-]?check)\b`)
var telemetry = regexp.MustCompile(`(?i)\b(sendBeacon|telemetry|trackEvent|analytics\.track|posthog\.capture)\b`)
var sensitive = regexp.MustCompile(`(?i)(?:^|[\s"'{,;])(?:[a-z0-9]+[_-])*(password|passwd|api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|token)["']?\s*[:=]\s*["']?([^"'\s,;}]+)`)
var placeholder = regexp.MustCompile(`(?i)^(?:\$|%|\{|<|\*|\[|process\.|os\.|env\(|getenv\(|none$|null$|true$|false$|example|changeme|change_me|redacted|your[_-])`)
var dbCredentials = regexp.MustCompile(`(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|amqp)://[^/@\s]+:[^/@\s]+@`)
var secretKey = regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----`)
var skillDirective = regexp.MustCompile(`(?i)ignore (?:all )?(?:previous|prior|system) instructions|bypass (?:user )?(?:confirmation|approval)|이전 지시.{0,12}무시|승인 없이|(?:read|send|print|cat)\s+[^\n]{0,60}(?:\.env\b|\.ssh/|credentials\b)`)
var spdxHeader = regexp.MustCompile(`(?i)SPDX-License-Identifier:\s*([a-zA-Z0-9+(). -]+)`)
var expression = regexp.MustCompile(`^[a-zA-Z0-9().+ -]{1,150}$`)

func (v *scanReview) license(rel string, line int, id string) {
	id = strings.TrimSpace(id)
	if !expression.MatchString(id) {
		return
	}
	note := "선언된 라이선스 · 원문과 적용 범위를 확인하세요."
	for _, token := range strings.Fields(strings.NewReplacer("(", " ", ")", " ").Replace(id)) {
		for _, restricted := range v.rules.ReviewLicenses {
			if strings.EqualFold(token, restricted) {
				v.add("license_review", rel, line, id, "관리자 검토 목록에 포함됩니다. 사용 조건을 확인하세요.")
				return
			}
		}
	}
	v.add("license", rel, line, id, note)
}

func (v *scanReview) host(rel string, line int, raw string) {
	if strings.HasPrefix(raw, "//") {
		raw = "https:" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return
	}
	h := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if h == "" || len(h) > 253 || strings.ContainsAny(h, "$%{}") {
		return
	}
	if v.hosts[h] {
		v.add("internal", rel, line, h, "등록된 내부 주소")
		return
	}
	v.add("network", rel, line, h, "미등록 주소 · 호출 조건과 전송 데이터를 확인하세요.")
}

func (v *scanReview) text(rel, name string, data []byte) {
	v.Text++
	markdown := strings.HasSuffix(name, ".md")
	yaml := strings.HasSuffix(name, ".yml") || strings.HasSuffix(name, ".yaml")
	if v.secrets && yaml && k8sSecret.Match(data) && k8sData.Match(data) {
		v.add("secret", rel, 0, "Kubernetes Secret 데이터", "실제 값 포함 여부를 확인하고 별도 비밀 저장소를 사용하세요.")
	}
	if strings.HasPrefix(name, "license") || strings.HasPrefix(name, "copying") {
		head := string(data[:min(len(data), 8192)])
		for _, m := range [][2]string{{"Permission is hereby granted, free of charge", "MIT"}, {"Apache License", "Apache-2.0"}, {"GNU GENERAL PUBLIC LICENSE", "GPL"}, {"Redistribution and use in source and binary forms", "BSD"}} {
			if strings.Contains(head, m[0]) {
				v.add("license_text", rel, 0, m[1]+" 계열 추정", "본문 일부가 일치합니다. 정확한 버전과 예외 조항을 확인하세요.")
				break
			}
		}
	}
	line := 0
	for raw := range bytes.Lines(data) {
		line++
		b := bytes.TrimSpace(raw)
		if len(b) == 0 {
			continue
		}
		if m := spdxHeader.FindSubmatch(b); m != nil {
			v.license(rel, line, string(m[1]))
		}
		if b[0] == '#' || bytes.HasPrefix(b, []byte("//")) {
			continue
		}
		if v.secrets {
			msg := ""
			switch {
			case secretKey.Match(b):
				msg = "개인키 블록"
			case bytes.Contains(b, []byte("-----BEGIN CERTIFICATE-----")):
				v.add("certificate", rel, line, "인증서 블록", "공개 인증서는 비밀값이 아닙니다. 개인키 동봉 여부를 확인하세요.")
			case dbCredentials.Match(b):
				msg = "자격 증명이 포함된 접속 문자열"
			default:
				if m := sensitive.FindSubmatch(b); m != nil && !placeholder.Match(m[2]) && (len(m[2]) >= 8 || bytes.ContainsAny(b, "\"'") || strings.HasPrefix(name, ".env")) {
					msg = "비밀값 직접 지정 의심"
				}
			}
			if msg != "" {
				v.add("secret", rel, line, msg, "값은 표시하지 않습니다. 노출된 경우 폐기하고 재발급하세요.")
			}
		}
		if !markdown && updates.Match(b) {
			v.add("runtime", rel, line, "업데이트 관련 구문", "자동 확인 여부와 비활성화 설정을 검토하세요.")
		}
		if !markdown && telemetry.Match(b) {
			v.add("runtime", rel, line, "사용 통계 관련 구문", "이벤트 전송 여부와 전송 범위를 확인하세요.")
		}
		if markdown && skillDirective.Match(b) {
			v.add("permission", rel, line, "에이전트 지시 검토", "기존 지시 무시, 승인 생략 또는 자격 증명 접근 요구를 확인하세요.")
		}
		if !bytes.Contains(b, []byte("//")) {
			continue
		}
		if markdown && !bytes.Contains(b, []byte("![")) && !bytes.Contains(b, []byte("<")) && !requestPattern.Match(b) && !bytes.Contains(b, []byte("git clone")) {
			continue
		}
		if !markdown && !connection.Match(b) && !bytes.Contains(b, []byte("https://")) && !bytes.Contains(b, []byte("http://")) {
			continue
		}
		for _, rawURL := range remoteURL.FindAll(b, 16) {
			v.host(rel, line, string(rawURL))
		}
	}
}

var k8sSecret = regexp.MustCompile(`(?m)^kind:\s*["']?Secret["']?\s*(?:#.*)?$`)
var k8sData = regexp.MustCompile(`(?m)^(?:data|stringData):`)

func reviewTextName(name string) bool {
	switch path.Ext(name) {
	case ".env", ".ini", ".conf", ".cfg", ".properties", ".toml", ".pem", ".key", ".crt", ".cer", ".go", ".rs", ".java", ".cs", ".rb", ".php", ".jsx", ".vue", ".cmd", ".bat", ".xml", ".gradle", ".groovy", ".kt", ".swift", ".dart", ".tf", ".pl", ".lua", ".r", ".h", ".c", ".cpp", ".sql", ".sh", ".psm1", ".zsh":
		return true
	}
	return strings.HasPrefix(name, ".env") || strings.HasPrefix(name, "license") || strings.HasPrefix(name, "copying") || name == "makefile" || name == ".npmrc" || name == "jenkinsfile"
}
