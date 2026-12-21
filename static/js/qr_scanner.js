/* Mobile-friendly QR Validation & Separate Physical Passage Confirmation */
(function () {
    "use strict";

    function getCsrfToken() {
        const el = document.querySelector('input[name="csrfmiddlewaretoken"]');
        return el ? el.value : "";
    }

    const startBtn = document.getElementById("btn-start-camera");
    const stopBtn = document.getElementById("btn-stop-camera");
    const cameraSelect = document.getElementById("camera-select");
    const manualForm = document.getElementById("qr-validate-form");
    const tokenInput = document.getElementById("qr-token-input");
    const apSelect = document.getElementById("access-point-select");
    const dirSelect = document.getElementById("direction-select");
    const resultBox = document.getElementById("qr-result-box");
    const confirmSection = document.getElementById("passage-confirm-section");
    const confirmBtn = document.getElementById("btn-confirm-passage");
    const denyBtn = document.getElementById("btn-record-denial");

    let html5Qr = null;
    let lastValidation = null;

    async function validateToken(tokenValue) {
        if (!tokenValue) return;
        const resp = await fetch("/api/v1/qr/validate/", {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                "X-CSRFToken": getCsrfToken(),
            },
            body: JSON.stringify({
                token: tokenValue,
                access_point_code: apSelect ? apSelect.value : "",
                intended_direction: dirSelect ? dirSelect.value : "ENTRY",
            }),
        });
        const data = await resp.json();
        lastValidation = data;
        renderValidationResult(data);
    }

    function renderValidationResult(data) {
        if (!resultBox) return;
        resultBox.classList.remove("d-none", "qr-result-valid", "qr-result-invalid");
        if (data.valid) {
            resultBox.classList.add("qr-result-valid");
            const h = data.holder || {};
            resultBox.innerHTML =
                '<h5 class="text-success fw-bold mb-2">VALID — Пропуск действителен</h5>' +
                `<div><strong>Владелец:</strong> ${h.holder_name || "-"}</div>` +
                `<div><strong>ID пропуска:</strong> ${h.public_id || "-"} (${h.pass_number || "-"})</div>` +
                `<div><strong>Тип / Режим:</strong> ${h.pass_type || "-"} / ${h.qr_mode || "-"}</div>` +
                `<div><strong>Подразделение / Организация:</strong> ${h.department || h.organization || "-"}</div>` +
                `<div class="small text-muted mt-1">Проверка выполнена: ${data.checked_at || ""} (проход ещё НЕ зарегистрирован)</div>`;
            if (confirmSection) confirmSection.classList.remove("d-none");
        } else {
            resultBox.classList.add("qr-result-invalid");
            resultBox.innerHTML =
                '<h5 class="text-danger fw-bold mb-2">INVALID — Доступ не подтверждён</h5>' +
                `<div><strong>Код причины:</strong> <code>${data.reason_code || "UNKNOWN"}</code></div>` +
                `<div class="small text-muted mt-1">Проверка выполнена: ${data.checked_at || ""}</div>`;
            if (confirmSection) confirmSection.classList.remove("d-none");
        }
    }

    async function recordPassage(eventType, result) {
        if (!lastValidation || !apSelect || !apSelect.value) {
            alert("Выберите точку доступа и выполните проверку QR.");
            return;
        }
        const resp = await fetch("/api/v1/access-events/", {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                "X-CSRFToken": getCsrfToken(),
            },
            body: JSON.stringify({
                qr_validation_id: lastValidation.validation_id,
                access_point_code: apSelect.value,
                event_type: eventType,
                result: result,
                reason_code: lastValidation.reason_code || "",
            }),
        });
        const ev = await resp.json();
        const statusEl = document.getElementById("passage-confirm-status");
        if (resp.ok) {
            if (statusEl) {
                statusEl.className = "alert alert-success mt-2";
                statusEl.textContent = `Фактический проход зарегистрирован: ${ev.event_type} (${ev.result}), ID: ${ev.id}`;
            }
        } else {
            if (statusEl) {
                statusEl.className = "alert alert-danger mt-2";
                statusEl.textContent = `Ошибка регистрации прохода: ${JSON.stringify(ev)}`;
            }
        }
    }

    if (manualForm) {
        manualForm.addEventListener("submit", function (e) {
            e.preventDefault();
            validateToken(tokenInput ? tokenInput.value.trim() : "");
        });
    }

    if (confirmBtn) {
        confirmBtn.addEventListener("click", function () {
            const dir = dirSelect ? dirSelect.value : "ENTRY";
            recordPassage(dir, "GRANTED");
        });
    }

    if (denyBtn) {
        denyBtn.addEventListener("click", function () {
            recordPassage("ACCESS_DENIED", "DENIED");
        });
    }

    if (startBtn && typeof Html5Qrcode !== "undefined") {
        Html5Qrcode.getCameras()
            .then(function (devices) {
                if (cameraSelect && devices && devices.length) {
                    cameraSelect.innerHTML = "";
                    devices.forEach(function (d) {
                        const opt = document.createElement("option");
                        opt.value = d.id;
                        opt.textContent = d.label || d.id;
                        cameraSelect.appendChild(opt);
                    });
                }
            })
            .catch(function () {});

        startBtn.addEventListener("click", function () {
            html5Qr = new Html5Qrcode("qr-reader");
            const camId = cameraSelect && cameraSelect.value ? cameraSelect.value : { facingMode: "environment" };
            html5Qr.start(
                camId,
                { fps: 10, qrbox: { width: 250, height: 250 } },
                function (decodedText) {
                    if (tokenInput) tokenInput.value = decodedText;
                    validateToken(decodedText);
                }
            );
        });
    }

    if (stopBtn) {
        stopBtn.addEventListener("click", function () {
            if (html5Qr) {
                html5Qr.stop().catch(function () {});
            }
        });
    }
})();
