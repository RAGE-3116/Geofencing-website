const API_URL = window.location.origin;

async function apiFetch(path, options = {}) {
    const headers = {
        'Content-Type': 'application/json',
        ...(options.headers || {}),
    };

    return fetch(`${API_URL}${path}`, {
        credentials: 'same-origin',
        ...options,
        headers,
    });
}

function getStoredUser() {
    return localStorage.getItem('loggedInUser');
}

function setStoredUser(username) {
    localStorage.setItem('loggedInUser', username);
}

function clearStoredUser() {
    localStorage.removeItem('loggedInUser');
}

function updateAuthNav() {
    const authLink = document.getElementById('authLink');
    const loggedInUser = getStoredUser();
    if (authLink && loggedInUser) {
        authLink.textContent = 'Profile';
        authLink.href = 'profile.html';
    }
}

function escapeHtml(value) {
    return String(value ?? '')
        .replaceAll('&', '&amp;')
        .replaceAll('<', '&lt;')
        .replaceAll('>', '&gt;')
        .replaceAll('"', '&quot;')
        .replaceAll("'", '&#039;');
}

function formatMoney(value) {
    return Number(value || 0).toLocaleString(undefined, {
        style: 'currency',
        currency: 'USD',
        minimumFractionDigits: 2,
    });
}

async function logoutUser() {
    try {
        await apiFetch('/logout', { method: 'POST', body: '{}' });
    } finally {
        clearStoredUser();
        window.location.href = 'login.html';
    }
}

updateAuthNav();
