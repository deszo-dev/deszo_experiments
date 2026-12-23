(function () {
  "use strict";

  var root = document.getElementById("app");
  var state = null;
  var chats = [];
  var forcedCredentials = false;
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

  function errorBlock() {
    if (!errorMessage) {
      return "";
    }
    return '<p class="error">' + escapeHtml(errorMessage) + "</p>";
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

  function isExportActive() {
    return (
      state &&
      state.job &&
      ["queued", "exporting", "waiting"].indexOf(state.job.status) !== -1
    );
  }

  function render() {
    if (!state) {
      root.innerHTML = card(
        "Подключение",
        "",
        '<p class="muted">Загрузка…</p>'
      );
      return;
    }

    if (isExportActive()) {
      renderExportProgress();
      beginPolling();
      return;
    }

    stopPolling();
    if (forcedCredentials || state.auth_stage === "credentials") {
      renderCredentials();
      return;
    }
    if (state.auth_stage === "phone") {
      renderPhone();
      return;
    }
    if (state.auth_stage === "code") {
      renderCode();
      return;
    }
    if (state.auth_stage === "password") {
      renderPassword();
      return;
    }
    renderChats();
  }

  function renderCredentials() {
    var back = state.credentials_configured
      ? '<button id="cancel-credentials" type="button" class="quiet">Использовать сохранённые параметры</button>'
      : "";
    root.innerHTML = card(
      "Параметры Telegram API",
      "Шаг 1 из 4",
      '<p class="muted">Создайте личное приложение в my.telegram.org → API development tools. Эти параметры сохраняются только локально.</p>' +
        '<form id="credentials-form">' +
        '<label>API ID<input name="api_id" inputmode="numeric" autocomplete="off" required></label>' +
        '<label>API hash<input name="api_hash" type="password" autocomplete="off" required></label>' +
        '<button type="submit">Сохранить и продолжить</button>' +
        "</form>" +
        back
    );

    document
      .getElementById("credentials-form")
      .addEventListener("submit", handleCredentials);
    var cancelButton = document.getElementById("cancel-credentials");
    if (cancelButton) {
      cancelButton.addEventListener("click", function () {
        forcedCredentials = false;
        errorMessage = "";
        render();
      });
    }
  }

  async function handleCredentials(event) {
    event.preventDefault();
    var form = event.currentTarget;
    await submitForm(form, async function () {
      var data = new FormData(form);
      await api("/api/credentials", {
        method: "POST",
        body: JSON.stringify({
          api_id: Number(data.get("api_id")),
          api_hash: String(data.get("api_hash") || "")
        })
      });
      forcedCredentials = false;
      await refresh();
    });
  }

  function renderPhone() {
    root.innerHTML = card(
      "Вход в Telegram",
      "Шаг 2 из 4",
      '<p class="muted">Код придёт в Telegram или по SMS, в зависимости от настроек аккаунта.</p>' +
        '<form id="phone-form">' +
        '<label>Номер телефона<input name="phone" type="tel" placeholder="+7 900 000-00-00" autocomplete="tel" required></label>' +
        '<button type="submit">Получить код</button>' +
        "</form>" +
        '<button id="edit-credentials" type="button" class="quiet">Изменить API-параметры</button>'
    );

    document.getElementById("phone-form").addEventListener("submit", handlePhone);
    document
      .getElementById("edit-credentials")
      .addEventListener("click", function () {
        forcedCredentials = true;
        errorMessage = "";
        render();
      });
  }

  async function handlePhone(event) {
    event.preventDefault();
    var form = event.currentTarget;
    await submitForm(form, async function () {
      var data = new FormData(form);
      await api("/api/auth/request-code", {
        method: "POST",
        body: JSON.stringify({ phone: String(data.get("phone") || "") })
      });
      await refresh();
    });
  }

  function renderCode() {
    root.innerHTML = card(
      "Подтвердите вход",
      "Шаг 3 из 4",
      '<p class="muted">Введите код, который прислал Telegram. Он не сохраняется.</p>' +
        '<form id="code-form">' +
        '<label>Код Telegram<input name="code" inputmode="numeric" autocomplete="one-time-code" required autofocus></label>' +
        '<button type="submit">Подтвердить</button>' +
        "</form>" +
        '<button id="restart-login" type="button" class="quiet">Начать вход заново</button>'
    );
    document.getElementById("code-form").addEventListener("submit", handleCode);
    document
      .getElementById("restart-login")
      .addEventListener("click", restartLogin);
  }

  async function handleCode(event) {
    event.preventDefault();
    var form = event.currentTarget;
    await submitForm(form, async function () {
      var data = new FormData(form);
      await api("/api/auth/verify-code", {
        method: "POST",
        body: JSON.stringify({ code: String(data.get("code") || "") })
      });
      await refresh();
    });
  }

  function renderPassword() {
    root.innerHTML = card(
      "Двухфакторная защита",
      "Шаг 3 из 4",
      '<p class="muted">Для этого аккаунта включён дополнительный пароль. Он не сохраняется.</p>' +
        '<form id="password-form">' +
        '<label>Пароль 2FA<input name="password" type="password" autocomplete="current-password" required autofocus></label>' +
        '<button type="submit">Войти</button>' +
        "</form>" +
        '<button id="restart-login" type="button" class="quiet">Начать вход заново</button>'
    );
    document
      .getElementById("password-form")
      .addEventListener("submit", handlePassword);
    document
      .getElementById("restart-login")
      .addEventListener("click", restartLogin);
  }

  async function handlePassword(event) {
    event.preventDefault();
    var form = event.currentTarget;
    await submitForm(form, async function () {
      var data = new FormData(form);
      await api("/api/auth/verify-password", {
        method: "POST",
        body: JSON.stringify({ password: String(data.get("password") || "") })
      });
      await refresh();
    });
  }

  async function restartLogin() {
    try {
      errorMessage = "";
      await api("/api/logout", { method: "POST", body: "{}" });
      await refresh();
    } catch (error) {
      errorMessage = error.message;
      render();
    }
  }

  function renderChats() {
    var completed = "";
    if (state.job && state.job.status === "completed") {
      completed =
        '<section class="result"><h2>Экспорт завершён</h2>' +
        '<p class="muted">Выгружено сообщений: ' +
        escapeHtml(state.job.exported_messages) +
        "</p>" +
        '<div class="path">' +
        escapeHtml(state.job.result_path || state.job.output_directory) +
        "</div></section><br>";
    }
    if (state.job && state.job.status === "failed") {
      completed =
        '<section class="result"><h2>Экспорт не завершён</h2>' +
        '<p class="muted">' +
        escapeHtml(state.job.error || "Повторите попытку.") +
        "</p>" +
        '<div class="path">' +
        escapeHtml(state.job.output_directory || "Папка не была создана") +
        "</div></section><br>";
    }

    root.innerHTML =
      completed +
      card(
        "Выберите чат",
        "Шаг 4 из 4",
        '<p class="muted">Доступны только облачные чаты текущего аккаунта. История будет выгружена полностью, без медиафайлов.</p>' +
          '<input id="chat-search" class="chat-search" type="search" placeholder="Поиск по названию или @username">' +
          '<div id="chat-list" class="chat-list"></div>' +
          '<button id="logout" type="button" class="quiet">Выйти и удалить временную сессию</button>'
      );

    document
      .getElementById("chat-search")
      .addEventListener("input", function (event) {
        renderChatList(event.currentTarget.value);
      });
    document.getElementById("logout").addEventListener("click", restartLogin);
    renderChatList("");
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
      channel: "Канал",
      saved_messages: "Избранное"
    };
    return labels[type] || type;
  }

  async function startExport(chatKey) {
    try {
      errorMessage = "";
      await api("/api/exports", {
        method: "POST",
        body: JSON.stringify({ chat_key: chatKey })
      });
      await refresh();
    } catch (error) {
      errorMessage = error.message;
      render();
    }
  }

  function renderExportProgress() {
    var job = state.job;
    var waiting =
      job.status === "waiting"
        ? "Telegram просит подождать " + escapeHtml(job.wait_seconds || 0) + " сек."
        : "Выгружаем историю чата «" + escapeHtml(job.chat_title) + "».";
    root.innerHTML = card(
      "Экспорт выполняется",
      "Не закрывайте приложение",
      '<div class="progress"><p class="status-line">' +
        waiting +
        "</p>" +
        '<div class="progress-bar"></div>' +
        '<p class="muted">Выгружено сообщений: ' +
        escapeHtml(job.exported_messages) +
        "</p>" +
        '<div class="path">' +
        escapeHtml(job.output_directory || "Подготовка папки…") +
        "</div></div>"
    );
  }

  async function submitForm(form, action) {
    var button = form.querySelector('button[type="submit"]');
    button.disabled = true;
    errorMessage = "";
    try {
      await action();
    } catch (error) {
      errorMessage = error.message;
      render();
    } finally {
      if (document.body.contains(button)) {
        button.disabled = false;
      }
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
    if (pollingTimer) {
      window.clearInterval(pollingTimer);
      pollingTimer = null;
    }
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
