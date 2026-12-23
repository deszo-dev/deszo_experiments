(function () {
  "use strict";

  var root = document.getElementById("app");
  var state = null;
  var chats = [];
  var errorMessage = "";
  var pollingTimer = null;

  function escapeHtml(value) {
    return String(value == null ? "" : value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#039;");
  }

  async function api(path, options) {
    var requestOptions = options || {};
    requestOptions.headers = Object.assign(
      { "Content-Type": "application/json" },
      requestOptions.headers || {}
    );
    var response = await fetch(path, requestOptions);
    var payload = await response.json().catch(function () {
      return {};
    });
    if (!response.ok) {
      throw new Error(payload.detail || "Не удалось выполнить запрос.");
    }
    return payload;
  }

  function card(title, step, content) {
    return (
      '<section class="card"><div class="toolbar"><h2>' +
      title +
      '</h2><span class="step">' +
      step +
      "</span></div>" +
      content +
      errorBlock() +
      "</section>"
    );
  }

  function errorBlock() {
    return errorMessage
      ? '<p class="error">' + escapeHtml(errorMessage) + "</p>"
      : "";
  }

  function isExportActive() {
    return (
      state &&
      state.job &&
      ["queued", "exporting"].indexOf(state.job.status) !== -1
    );
  }

  function shouldPoll() {
    if (!state) {
      return true;
    }
    return (
      isExportActive() ||
      ["starting", "qr", "password", "waiting", "loading_chats"].indexOf(
        state.auth_stage
      ) !== -1
    );
  }

  function render() {
    if (!state) {
      root.innerHTML = card("Подключение", "", '<p class="muted">Загрузка…</p>');
      beginPolling();
      return;
    }

    if (shouldPoll()) {
      beginPolling();
    } else {
      stopPolling();
    }

    if (!state.tdl_available) {
      renderUnavailable();
      return;
    }
    if (isExportActive()) {
      renderExportProgress();
      return;
    }
    if (state.auth_stage === "password") {
      // Keep typed input across the one-second state poll.
      if (!document.getElementById("password-form") || errorMessage) renderPassword();
      return;
    }
    if (
      ["starting", "qr", "waiting", "loading_chats"].indexOf(
        state.auth_stage
      ) !== -1
    ) {
      renderLoginProgress();
      return;
    }
    if (state.auth_stage === "error") {
      renderLoginError();
      return;
    }
    if (state.authenticated) {
      renderChats();
      return;
    }
    renderWelcome();
  }

  function renderUnavailable() {
    root.innerHTML = card(
      "Нужен tdl",
      "Подготовка",
      '<p class="muted">Локальный бинарник <code>runtime\\tdl\\bin\\tdl.exe</code> не найден. ' +
        "Установите portable-версию tdl в эту папку и обновите страницу.</p>"
    );
  }

  function renderWelcome() {
    var restore = state.has_local_session
      ? '<button id="restore-session" type="button" class="secondary">Использовать локальную сессию</button>'
      : "";
    root.innerHTML = card(
      "Вход в Telegram",
      "Шаг 1 из 3",
      '<p class="muted">Откройте QR-код на следующем шаге и отсканируйте его из приложения Telegram. API ID и API hash не нужны.</p>' +
        '<div class="actions"><button id="start-qr" type="button">Войти по QR-коду</button>' +
        restore +
        "</div>" +
        '<p class="fine-print">Сессионные данные tdl сохраняются локально в <code>sessions\\browser</code>. Их можно удалить из этого интерфейса после работы.</p>'
    );
    document.getElementById("start-qr").addEventListener("click", startQrLogin);
    var restoreButton = document.getElementById("restore-session");
    if (restoreButton) {
      restoreButton.addEventListener("click", restoreSession);
    }
  }

  function renderLoginProgress() {
    var body =
      '<p class="muted">' +
      escapeHtml(state.login_message || "Подключаемся к Telegram…") +
      "</p>";
    if (state.auth_stage === "qr") {
      body +=
        '<div class="qr-frame"><canvas id="qr-canvas" aria-label="QR-код для входа в Telegram"></canvas></div>' +
        '<p class="fine-print">В Telegram на телефоне: «Настройки» → «Устройства» → «Подключить устройство». Если код обновится, страница покажет новый.</p>';
    } else {
      body += '<div class="progress-bar" aria-label="Выполняется"></div>';
    }
    body +=
      '<div class="actions"><button id="cancel-login" type="button" class="secondary">Отменить вход</button></div>';
    root.innerHTML = card("Вход в Telegram", "Шаг 1 из 3", body);
    document.getElementById("cancel-login").addEventListener("click", cancelLogin);
    if (state.auth_stage === "qr") {
      drawQrCode(state.qr_art || "");
    }
  }

  function renderPassword() {
    root.innerHTML = card(
      "Двухфакторная защита",
      "Шаг 1 из 3",
      '<p class="muted">' +
        escapeHtml(state.login_message || "Telegram запрашивает пароль 2FA.") +
        " Пароль передаётся только локальному процессу tdl и не сохраняется.</p>" +
        '<form id="password-form">' +
        '<label>Пароль 2FA<input name="password" type="password" autocomplete="current-password" required autofocus></label>' +
        '<button type="submit">Продолжить</button>' +
        "</form>" +
        '<button id="cancel-login" type="button" class="quiet">Отменить вход</button>'
    );
    document.getElementById("password-form").addEventListener("submit", submitPassword);
    document.getElementById("cancel-login").addEventListener("click", cancelLogin);
  }

  function renderLoginError() {
    root.innerHTML = card(
      "Не удалось войти",
      "Шаг 1 из 3",
      '<p class="muted">' +
        escapeHtml(state.login_error || "Повторите попытку.") +
        "</p>" +
        '<div class="actions"><button id="retry-login" type="button">Новый QR-код</button></div>'
    );
    document.getElementById("retry-login").addEventListener("click", startQrLogin);
  }

  function renderChats() {
    var result = completedExportBlock();
    root.innerHTML =
      result +
      card(
        "Выберите чат",
        "Шаг 2 из 3",
        '<p class="muted">Найдите доступный чат и запустите экспорт. tdl сохраняет сообщения и метаданные, но не скачивает медиафайлы.</p>' +
          '<input id="chat-search" class="chat-search" type="search" placeholder="Поиск по названию или @username">' +
          '<div id="chat-list" class="chat-list"></div>' +
          '<div class="actions lower-actions">' +
          '<button id="clear-session" type="button" class="quiet">Удалить локальную сессию</button>' +
          "</div>" +
          '<p class="fine-print">Удаление очищает только локальные данные tdl. При необходимости отзовите устройство и в настройках Telegram.</p>'
      );
    document
      .getElementById("chat-search")
      .addEventListener("input", function (event) {
        renderChatList(event.currentTarget.value);
      });
    document.getElementById("clear-session").addEventListener("click", clearSession);
    renderChatList("");
  }

  function completedExportBlock() {
    if (!state.job || state.job.status === "queued" || state.job.status === "exporting") {
      return "";
    }
    if (state.job.status === "completed") {
      return (
        '<section class="result"><h2>Экспорт завершён</h2>' +
        '<p class="muted">Выгружено сообщений: ' +
        escapeHtml(state.job.exported_messages) +
        "</p>" +
        '<div class="path">' +
        escapeHtml(state.job.result_path || state.job.output_directory) +
        "</div></section><br>"
      );
    }
    return (
      '<section class="result"><h2>Экспорт не завершён</h2>' +
      '<p class="muted">' +
      escapeHtml(state.job.error || "Повторите попытку.") +
      "</p>" +
      '<div class="path">' +
      escapeHtml(state.job.output_directory || "Папка не создана") +
      "</div></section><br>"
    );
  }

  function renderChatList(query) {
    var list = document.getElementById("chat-list");
    if (!list) {
      return;
    }
    var normalized = String(query || "").trim().toLocaleLowerCase();
    var visible = chats.filter(function (chat) {
      return (
        !normalized ||
        String(chat.title || "").toLocaleLowerCase().indexOf(normalized) !== -1 ||
        String(chat.username || "").toLocaleLowerCase().indexOf(normalized) !== -1
      );
    });
    if (!visible.length) {
      list.innerHTML = '<p class="empty">Чаты не найдены.</p>';
      return;
    }
    list.innerHTML = visible
      .map(function (chat) {
        var username = chat.username ? " · @" + escapeHtml(chat.username) : "";
        return (
          '<article class="chat-row"><div><div class="chat-title">' +
          escapeHtml(chat.title) +
          '</div><div class="chat-meta">' +
          escapeHtml(chatTypeLabel(chat.type)) +
          username +
          '</div></div><button type="button" data-chat-key="' +
          escapeHtml(chat.key) +
          '">Экспортировать</button></article>'
        );
      })
      .join("");
    Array.prototype.forEach.call(
      list.querySelectorAll("[data-chat-key]"),
      function (button) {
        button.addEventListener("click", function () {
          startExport(button.getAttribute("data-chat-key"));
        });
      }
    );
  }

  function chatTypeLabel(type) {
    var labels = {
      private: "Личный чат",
      group: "Группа",
      channel: "Канал"
    };
    return labels[type] || type;
  }

  function renderExportProgress() {
    var job = state.job;
    root.innerHTML = card(
      "Экспорт выполняется",
      "Шаг 3 из 3",
      '<div class="progress"><p class="status-line">Выгружаем историю чата «' +
        escapeHtml(job.chat_title) +
        "». Это может занять некоторое время.</p>" +
        '<div class="progress-bar"></div>' +
        '<p class="muted">Количество сообщений станет известно после завершения.</p>' +
        '<div class="path">' +
        escapeHtml(job.output_directory || "Подготовка папки…") +
        "</div>" +
        '<button id="cancel-export" type="button" class="secondary">Отменить экспорт</button></div>'
    );
    document.getElementById("cancel-export").addEventListener("click", cancelExport);
  }

  function drawQrCode(art) {
    var canvas = document.getElementById("qr-canvas");
    if (!canvas || !art) {
      return;
    }
    var lines = String(art).replace(/\r/g, "").split("\n");
    while (lines.length && lines[lines.length - 1] === "") {
      lines.pop();
    }
    if (!lines.length) {
      return;
    }
    var width = lines.reduce(function (largest, line) {
      return Math.max(largest, line.length);
    }, 0);
    if (!width) {
      return;
    }
    var moduleSize = 6;
    canvas.width = width * moduleSize;
    canvas.height = lines.length * 2 * moduleSize;
    var context = canvas.getContext("2d");
    context.fillStyle = "#ffffff";
    context.fillRect(0, 0, canvas.width, canvas.height);
    context.fillStyle = "#000000";
    lines.forEach(function (line, y) {
      for (var x = 0; x < width; x += 1) {
        var symbol = line.charAt(x) || " ";
        if (symbol === "█" || symbol === "▀") {
          context.fillRect(x * moduleSize, y * 2 * moduleSize, moduleSize, moduleSize);
        }
        if (symbol === "█" || symbol === "▄") {
          context.fillRect(
            x * moduleSize,
            (y * 2 + 1) * moduleSize,
            moduleSize,
            moduleSize
          );
        }
      }
    });
  }

  async function startQrLogin() {
    try {
      errorMessage = "";
      state = await api("/api/login/qr", { method: "POST", body: "{}" });
      render();
    } catch (error) {
      errorMessage = error.message;
      render();
    }
  }

  async function restoreSession() {
    try {
      errorMessage = "";
      state = await api("/api/session/restore", { method: "POST", body: "{}" });
      await refresh();
    } catch (error) {
      errorMessage = error.message;
      render();
    }
  }

  async function cancelLogin() {
    try {
      errorMessage = "";
      state = await api("/api/login/cancel", { method: "POST", body: "{}" });
      render();
    } catch (error) {
      errorMessage = error.message;
      render();
    }
  }

  async function submitPassword(event) {
    event.preventDefault();
    var form = event.currentTarget;
    var button = form.querySelector('button[type="submit"]');
    button.disabled = true;
    try {
      errorMessage = "";
      var data = new FormData(form);
      state = await api("/api/login/password", {
        method: "POST",
        body: JSON.stringify({ password: String(data.get("password") || "") })
      });
      form.reset();
      render();
    } catch (error) {
      errorMessage = error.message;
      render();
    } finally {
      if (document.body.contains(button)) {
        button.disabled = false;
      }
    }
  }

  async function startExport(chatKey) {
    try {
      errorMessage = "";
      state.job = await api("/api/exports", {
        method: "POST",
        body: JSON.stringify({ chat_key: chatKey })
      });
      render();
    } catch (error) {
      errorMessage = error.message;
      render();
    }
  }

  async function cancelExport() {
    try {
      errorMessage = "";
      var response = await api("/api/exports/cancel", {
        method: "POST",
        body: "{}"
      });
      state.job = response.job;
      render();
    } catch (error) {
      errorMessage = error.message;
      render();
    }
  }

  async function clearSession() {
    if (!window.confirm("Удалить локальную сессию tdl? Вход в браузерном интерфейсе потребуется снова.")) {
      return;
    }
    try {
      errorMessage = "";
      state = await api("/api/session/clear", { method: "POST", body: "{}" });
      chats = [];
      render();
    } catch (error) {
      errorMessage = error.message;
      render();
    }
  }

  function beginPolling() {
    if (pollingTimer) {
      return;
    }
    pollingTimer = window.setInterval(function () {
      refresh();
    }, 1000);
  }

  function stopPolling() {
    if (!pollingTimer) {
      return;
    }
    window.clearInterval(pollingTimer);
    pollingTimer = null;
  }

  async function refresh() {
    try {
      state = await api("/api/state");
      if (state.authenticated && !isExportActive()) {
        var response = await api("/api/chats");
        chats = response.items || [];
      }
      render();
    } catch (error) {
      stopPolling();
      root.innerHTML = card(
        "Соединение потеряно",
        "",
        '<p class="muted">Не удалось связаться с локальным приложением: ' +
          escapeHtml(error.message) +
          "</p>"
      );
    }
  }

  refresh();
})();
