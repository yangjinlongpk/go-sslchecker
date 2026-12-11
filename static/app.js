(function () {
  document.addEventListener("submit", function (event) {
    var form = event.target;
    if (!form || form.tagName !== "FORM") return;
    if ((form.getAttribute("method") || "").toLowerCase() !== "post") return;
    if (event.defaultPrevented) return;
    event.preventDefault();
    sendForm(form, event.submitter || null);
  });

  document.addEventListener("click", function (event) {
    var img = event.target && event.target.closest ? event.target.closest(".captcha img") : null;
    if (!img) return;
    img.src = "/login/captcha?t=" + Date.now();
  });

  function sendForm(form, submitter) {
    var button = submitter && submitter.tagName === "BUTTON" ? submitter : null;
    var label = button ? button.textContent : "";
    if (button) {
      button.disabled = true;
      button.textContent = "处理中…";
    }
    var data = new FormData(form);
    if (submitter && submitter.name) data.append(submitter.name, submitter.value);
    fetch(form.action, {
      method: "POST",
      body: data,
      credentials: "same-origin",
      headers: { "X-SSL-Async": "1", "Accept": "application/json" }
    }).then(function (res) {
      return res.text().then(function (text) {
        return { res: res, text: text };
      });
    }).then(function (got) {
      if (got.res.status === 401) {
        go(parseJSON(got.text).location || "/login");
        return;
      }
      if (!got.res.ok) {
        showFlash(got.text || "请求失败", false);
        restore(button, label);
        return;
      }
      var body = parseJSON(got.text);
      if (!body) {
        showFlash("响应无法读取", false);
        restore(button, label);
        return;
      }
      if (body.csrf) setCSRF(body.csrf);
      if (body.html) {
        replaceMain(body.html);
        restore(button, label);
        return;
      }
      var dest = new URL(body.location || location.pathname, location.origin);
      if (dest.pathname === location.pathname) {
        return refreshMain().then(function () {
          restore(button, label);
        });
      }
      go(dest.pathname + dest.search);
    }).catch(function () {
      showFlash("网络错误，请重试", false);
      restore(button, label);
    });
  }

  function refreshMain() {
    return fetch(location.pathname + location.search, {
      credentials: "same-origin",
      headers: { "X-SSL-Partial": "1" }
    }).then(function (res) {
      if (res.status === 401) {
        return res.json().catch(function () { return {}; }).then(function (body) {
          go(body.location || "/login");
          return false;
        });
      }
      if (!res.ok) {
        showFlash("页面更新失败", false);
        return false;
      }
      return res.text().then(function (html) {
        replaceMain(html);
        return true;
      });
    });
  }

  function replaceMain(html) {
    var main = document.querySelector("main");
    if (!main) {
      location.reload();
      return;
    }
    var y = window.scrollY;
    html = html.replace(/src="\/login\/captcha(?:\?[^"]*)?"/g, 'src="/login/captcha?t=' + Date.now() + '"');
    main.innerHTML = html;
    window.scrollTo(0, y);
  }

  function setCSRF(value) {
    var inputs = document.querySelectorAll('input[name="csrf"]');
    for (var i = 0; i < inputs.length; i++) inputs[i].value = value;
  }

  function showFlash(message, ok) {
    var main = document.querySelector("main");
    if (!main || !message) return;
    var old = main.querySelector(":scope > .flash");
    if (old) old.remove();
    var p = document.createElement("p");
    p.className = ok === false ? "flash bad" : "flash";
    p.textContent = message;
    main.insertBefore(p, main.firstChild);
  }

  function restore(button, label) {
    if (!button || !button.isConnected) return;
    button.disabled = false;
    button.textContent = label;
  }

  function parseJSON(text) {
    try {
      return JSON.parse(text);
    } catch (err) {
      return null;
    }
  }

  function go(path) {
    location.assign(path);
  }
})();
