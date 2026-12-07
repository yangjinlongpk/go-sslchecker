package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

func main() {
	data := flag.String("data", "data", "数据目录，存放 SQLite 数据库和备份")
	addr := flag.String("addr", "127.0.0.1:8787", "Web 监听地址")
	password := flag.String("password", "", "管理员口令。也可用环境变量 SSLCHECKER_PASSWORD，传入后写入数据库并取消强制改密")
	apply := flag.Bool("apply", false, "把 -password 写入数据库后退出，不启动网站。忘记口令时使用")
	resetMFA := flag.Bool("reset-mfa", false, "关闭 MFA 并清除密钥，写入数据库后退出，不启动网站")
	check := flag.String("check", "", "只检测一个域名并打印结果，不启动网站")
	showVersion := flag.Bool("version", false, "打印版本后退出")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "go-sslchecker %s\n\n用法:\n  go-sslchecker [-data 目录] [-addr 地址]\n\n", version)
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\n单次检测:\n  go-sslchecker -check example.com\n  go-sslchecker -check example.com:8443\n")
		fmt.Fprintf(os.Stderr, "\n忘记口令:\n  go-sslchecker -data 目录 -password '新口令至少八位' -apply\n丢失 MFA:\n  go-sslchecker -data 目录 -reset-mfa\n两者一起处理:\n  go-sslchecker -data 目录 -password '新口令至少八位' -reset-mfa\n")
		fmt.Fprintf(os.Stderr, "退出码: 0 正常, 1 警告, 2 严重, 3 检测失败, 4 参数错误\n")
	}
	flag.Parse()
	if *showVersion {
		fmt.Println("go-sslchecker", version)
		return
	}
	if *check != "" {
		if *resetMFA || *apply {
			fmt.Fprintln(os.Stderr, "-check 不能和 -reset-mfa 或 -apply 一起使用")
			os.Exit(4)
		}
		os.Exit(runCheck(*check))
	}
	if *password == "" {
		*password = os.Getenv("SSLCHECKER_PASSWORD")
	}
	if *apply && *password == "" && !*resetMFA {
		log.Fatal("-apply 需要同时指定 -password 或 -reset-mfa")
	}
	abs, err := filepath.Abs(*data)
	if err != nil {
		log.Fatal(err)
	}
	store, err := OpenStore(abs)
	if err != nil {
		log.Fatal(err)
	}
	defer store.Close()
	if *password != "" {
		hash, err := hashPassword(*password)
		if err != nil {
			log.Fatal(err)
		}
		if err := store.SetPassword(hash); err != nil {
			log.Fatal(err)
		}
		if err := store.SetMustChange(false); err != nil {
			log.Fatal(err)
		}
		log.Printf("已写入管理员口令")
	} else {
		plain, err := store.EnsureInitialPassword()
		if err != nil {
			log.Fatal(err)
		}
		if plain != "" {
			log.Printf("已生成初始口令并写入数据库")
			fmt.Fprintf(os.Stderr, "\n初始管理员口令（只显示这一次，请连同短横线一起输入，登录后必须修改）:\n%s\n\n", plain)
		}
	}
	if *resetMFA {
		if err := store.ClearMFA(); err != nil {
			log.Fatal(err)
		}
		log.Printf("已关闭 MFA 并清除密钥")
	}
	if *resetMFA || *apply {
		return
	}
	st, err := store.Settings()
	if err != nil {
		log.Fatal(err)
	}
	if err := listenAllowed(*addr, st.PasswordHash != ""); err != nil {
		log.Fatal(err)
	}
	app, err := newApp(store, *addr, shanghai())
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	app.root = ctx
	srv := &http.Server{
		Addr:              *addr,
		Handler:           app.routes(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		log.Printf("go-sslchecker %s 监听 http://%s", version, *addr)
		log.Printf("数据目录 %s", abs)
		if st.Webhook != "" {
			log.Printf("企业微信通知已配置")
		}
		errCh <- srv.ListenAndServe()
	}()
	go app.loop(ctx)
	select {
	case <-ctx.Done():
		shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shut)
	case err := <-errCh:
		if err != nil && err != http.ErrServerClosed {
			log.Fatal(err)
		}
	}
}

func runCheck(line string) int {
	item, err := parseTarget(line, 443)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 4
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	res := CheckHost(ctx, item.Host, item.Port, time.Now(), 30, 14, "")
	printResult(os.Stdout, item, res)
	switch res.Status {
	case statusOK:
		return 0
	case statusWarn:
		return 1
	case statusCrit:
		return 2
	default:
		return 3
	}
}

func printResult(w io.Writer, item target, res Result) {
	fmt.Fprintf(w, "%s  %s\n", net.JoinHostPort(item.Host, strconv.Itoa(item.Port)), statusText(res.Status))
	if res.Error != "" {
		fmt.Fprintf(w, "错误: %s\n", res.Error)
	}
	if res.HasLeaf {
		fmt.Fprintf(w, "主体: %s\n颁发者: %s\n到期: %s (%s)\n指纹: %s\n",
			res.Subject, res.Issuer, res.NotAfter.UTC().Format(time.RFC3339), expiryLabel(res.CheckedAt, res.NotAfter), res.Fingerprint)
	}
	if res.TLSVersion != "" {
		fmt.Fprintf(w, "握手: %s  %s  %s\n", res.TLSVersion, res.Cipher, res.Group)
		if res.Verified {
			fmt.Fprintf(w, "信任库: 通过\n")
		} else if res.VerifyError != "" {
			fmt.Fprintf(w, "信任库: %s\n", res.VerifyError)
		}
	}
	for _, f := range res.Findings {
		label := "参考"
		switch f.Severity {
		case sevCrit:
			label = "严重"
		case sevWarn:
			label = "警告"
		}
		fmt.Fprintf(w, "\n[%s] %s\n%s\n", label, f.Title, f.Detail)
		if f.Action != "" {
			fmt.Fprintf(w, "处理: %s\n", f.Action)
		}
	}
}
