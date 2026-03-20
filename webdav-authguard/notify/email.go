package notify

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"net"
	"net/smtp"
	"text/template"
	"time"
)

const emailTemplate = `From: {{.From}}
To: {{.To}}
Subject: {{.Subject}}
Date: {{.Date}}
Content-Type: text/plain; charset=UTF-8

IP Address: {{.IP}}
Event Type: {{.Type}}
Timestamp: {{.Timestamp}}
{{- if .FailCount}}
Failure Count: {{.FailCount}}
{{- end}}
{{- if .BannedUntil}}
Banned Until: {{.BannedUntil}}
{{- end}}
`

type EmailNotifier struct {
	enabled            bool
	host               string
	port               int
	user               string
	pass               string
	from               string
	to                 []string
	subject            string
	useTLS             bool
	useStartTLS        bool
	insecureSkipVerify bool
	tmpl               *template.Template
}

func NewEmailNotifier(enabled bool, host string, port int, user, pass, from string, to []string, subject string, useTLS, useStartTLS, insecureSkipVerify bool) *EmailNotifier {
	tmpl := template.Must(template.New("email").Parse(emailTemplate))
	return &EmailNotifier{
		enabled:            enabled,
		host:               host,
		port:               port,
		user:               user,
		pass:               pass,
		from:               from,
		to:                 to,
		subject:            subject,
		useTLS:             useTLS,
		useStartTLS:        useStartTLS,
		insecureSkipVerify: insecureSkipVerify,
		tmpl:               tmpl,
	}
}

func (e *EmailNotifier) Enabled() bool {
	return e.enabled && e.host != "" && len(e.to) > 0
}

func (e *EmailNotifier) Notify(event Event) error {
	if !e.Enabled() {
		return nil
	}

	data := struct {
		From        string
		To          string
		Subject     string
		Date        string
		IP          string
		Type        string
		Timestamp   string
		FailCount   int
		BannedUntil string
	}{
		From:      e.from,
		To:        joinAddresses(e.to),
		Subject:   e.subject,
		Date:      time.Now().Format(time.RFC1123Z),
		IP:        event.IP,
		Type:      event.Type,
		Timestamp: event.Timestamp.Format(time.RFC3339),
	}

	if event.FailCount > 0 {
		data.FailCount = event.FailCount
	}
	if !event.BannedUntil.IsZero() {
		data.BannedUntil = event.BannedUntil.Format(time.RFC3339)
	}

	var buf bytes.Buffer
	if err := e.tmpl.Execute(&buf, data); err != nil {
		return fmt.Errorf("execute email template: %w", err)
	}

	addr := fmt.Sprintf("%s:%d", e.host, e.port)

	if e.useStartTLS {
		return e.sendMailStartTLS(addr, buf.Bytes())
	}

	if e.useTLS {
		return e.sendMailTLS(addr, buf.Bytes())
	}

	var auth smtp.Auth
	if e.user != "" && e.pass != "" {
		auth = smtp.PlainAuth("", e.user, e.pass, e.host)
	}

	if err := smtp.SendMail(addr, auth, e.from, e.to, buf.Bytes()); err != nil {
		return fmt.Errorf("send email: %w", err)
	}

	return nil
}

func (e *EmailNotifier) sendMailTLS(addr string, msg []byte) error {
	tlsConfig := &tls.Config{
		ServerName:         e.host,
		InsecureSkipVerify: e.insecureSkipVerify,
	}

	conn, err := tls.Dial("tcp", addr, tlsConfig)
	if err != nil {
		return fmt.Errorf("tls dial: %w", err)
	}
	defer conn.Close()

	client, err := smtp.NewClient(conn, e.host)
	if err != nil {
		return fmt.Errorf("smtp client: %w", err)
	}
	defer client.Close()

	if e.user != "" && e.pass != "" {
		auth := smtp.PlainAuth("", e.user, e.pass, e.host)
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("smtp auth: %w", err)
		}
	}

	if err := client.Mail(e.from); err != nil {
		return fmt.Errorf("smtp mail: %w", err)
	}

	for _, to := range e.to {
		if err := client.Rcpt(to); err != nil {
			return fmt.Errorf("smtp rcpt: %w", err)
		}
	}

	w, err := client.Data()
	if err != nil {
		return fmt.Errorf("smtp data: %w", err)
	}
	defer w.Close()

	_, err = w.Write(msg)
	if err != nil {
		return fmt.Errorf("write message: %w", err)
	}

	return client.Quit()
}

func (e *EmailNotifier) sendMailStartTLS(addr string, msg []byte) error {
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	defer conn.Close()

	client, err := smtp.NewClient(conn, e.host)
	if err != nil {
		return fmt.Errorf("smtp client: %w", err)
	}
	defer client.Close()

	if err := client.StartTLS(&tls.Config{ServerName: e.host, InsecureSkipVerify: e.insecureSkipVerify}); err != nil {
		return fmt.Errorf("starttls: %w", err)
	}

	if e.user != "" && e.pass != "" {
		auth := smtp.PlainAuth("", e.user, e.pass, e.host)
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("smtp auth: %w", err)
		}
	}

	if err := client.Mail(e.from); err != nil {
		return fmt.Errorf("smtp mail: %w", err)
	}

	for _, to := range e.to {
		if err := client.Rcpt(to); err != nil {
			return fmt.Errorf("smtp rcpt: %w", err)
		}
	}

	w, err := client.Data()
	if err != nil {
		return fmt.Errorf("smtp data: %w", err)
	}
	defer w.Close()

	_, err = w.Write(msg)
	if err != nil {
		return fmt.Errorf("write message: %w", err)
	}

	return client.Quit()
}

func joinAddresses(addrs []string) string {
	result := ""
	for i, addr := range addrs {
		if i > 0 {
			result += ", "
		}
		result += addr
	}
	return result
}
