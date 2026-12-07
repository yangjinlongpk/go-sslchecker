package main

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
)

type target struct {
	Host string
	Port int
}

func parseTarget(line string, defaultPort int) (target, error) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return target{}, errSkip
	}
	if strings.Contains(line, "://") {
		return target{}, fmt.Errorf("不要写协议和路径，只写域名或域名:端口")
	}
	host, port, err := splitHostPortLine(line, defaultPort)
	if err != nil {
		return target{}, err
	}
	host, err = normalizeHost(host)
	if err != nil {
		return target{}, err
	}
	if port < 1 || port > 65535 {
		return target{}, fmt.Errorf("端口无效")
	}
	return target{Host: host, Port: port}, nil
}

func parseLines(text string, defaultPort int) ([]target, []string) {
	var out []target
	var errs []string
	seen := map[string]bool{}
	for i, line := range strings.Split(text, "\n") {
		item, err := parseTarget(line, defaultPort)
		if err == errSkip {
			continue
		}
		if err != nil {
			errs = append(errs, fmt.Sprintf("第 %d 行: %s", i+1, err.Error()))
			continue
		}
		key := item.Host + ":" + strconv.Itoa(item.Port)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, item)
	}
	return out, errs
}

func splitHostPortLine(line string, def int) (string, int, error) {
	if strings.HasPrefix(line, "[") {
		host, portStr, err := net.SplitHostPort(line)
		if err != nil {
			inner := strings.TrimSuffix(strings.TrimPrefix(line, "["), "]")
			if net.ParseIP(inner) != nil && !strings.Contains(line, "]:") {
				return inner, def, nil
			}
			return "", 0, fmt.Errorf("IPv6 请写成 [地址]:端口")
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			return "", 0, fmt.Errorf("端口无效")
		}
		return host, port, nil
	}
	if ip := net.ParseIP(line); ip != nil {
		return ip.String(), def, nil
	}
	if strings.Count(line, ":") > 1 {
		return "", 0, fmt.Errorf("IPv6 请写成 [地址]:端口")
	}
	if strings.Count(line, ":") == 1 {
		host, portStr, _ := strings.Cut(line, ":")
		port, err := strconv.Atoi(portStr)
		if err != nil {
			return "", 0, fmt.Errorf("端口无效")
		}
		return host, port, nil
	}
	return line, def, nil
}

func normalizeHost(host string) (string, error) {
	host = strings.TrimSpace(host)
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return "", fmt.Errorf("域名为空")
	}
	if strings.ContainsAny(host, " /\\?#@") || strings.Contains(host, "..") {
		return "", fmt.Errorf("域名不能包含路径、空格或空标签")
	}
	if strings.HasPrefix(host, "*.") {
		return "", fmt.Errorf("不能监控通配符，请填写具体主机名")
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), nil
	}
	ascii, err := idna.Lookup.ToASCII(strings.ToLower(host))
	if err != nil || ascii == "" || len(ascii) > 253 {
		return "", fmt.Errorf("域名无效")
	}
	for _, label := range strings.Split(ascii, ".") {
		if label == "" || len(label) > 63 {
			return "", fmt.Errorf("域名无效")
		}
	}
	return ascii, nil
}

var errSkip = fmt.Errorf("skip")
