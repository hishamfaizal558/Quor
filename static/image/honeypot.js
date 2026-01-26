const logTable = document.getElementById("logTable");
const statusBadge = document.getElementById("hpStatus");

function setStatus(running) {
    if (running) {
        statusBadge.textContent = "Running";
        statusBadge.className = "status running";
    } else {
        statusBadge.textContent = "Stopped";
        statusBadge.className = "status stopped";
    }
}

function startHP() {
    fetch("/api/honeypot/start")
        .then(res => res.json())
        .then(() => setStatus(true))
        .catch(() => alert("Failed to start honeypot"));
}

function stopHP() {
    fetch("/api/honeypot/stop")
        .then(res => res.json())
        .then(() => setStatus(false))
        .catch(() => alert("Failed to stop honeypot"));
}

function updateTable(data) {
    if (!data.length) {
        logTable.innerHTML = `
            <tr class="empty">
                <td colspan="4">No attacks captured yet</td>
            </tr>`;
        return;
    }

    logTable.innerHTML = data.map(log => `
        <tr>
            <td>${log.username || "-"}</td>
            <td>${log.password || "-"}</td>
            <td>${log.ip || "-"}</td>
            <td>${log.time || "-"}</td>
        </tr>
    `).join("");

    // Auto scroll to bottom
    logTable.parentElement.scrollTop = logTable.parentElement.scrollHeight;
}

setInterval(() => {
    fetch("/api/honeypot/logs")
        .then(res => res.json())
        .then(updateTable)
        .catch(err => console.error("Log fetch failed", err));
}, 2000);
