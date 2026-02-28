/**
 * OpenSecurityChampions - Core JavaScript utilities
 */
(function() {
    'use strict';

    var api = {
        get: function(url) {
            return fetch(url, {
                headers: { 'Accept': 'application/json' }
            }).then(function(resp) {
                if (!resp.ok) throw new Error('Request failed: ' + resp.status);
                return resp.json();
            });
        },
        post: function(url, data) {
            return fetch(url, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'Accept': 'application/json'
                },
                body: JSON.stringify(data)
            }).then(function(resp) {
                return resp.json().then(function(body) {
                    if (!resp.ok) {
                        var err = new Error(body.detail || 'Request failed');
                        err.status = resp.status;
                        err.body = body;
                        throw err;
                    }
                    return body;
                });
            });
        }
    };

    function showNotification(message, type) {
        type = type || 'info';
        var div = document.createElement('div');
        div.className = 'notification ' + type;
        div.textContent = message;
        div.style.animation = 'slideIn 0.3s ease-out';
        document.body.appendChild(div);
        setTimeout(function() {
            div.style.animation = 'slideOut 0.3s ease-in';
            setTimeout(function() {
                if (div.parentNode) div.parentNode.removeChild(div);
            }, 300);
        }, 3000);
    }

    // Inject notification animation CSS
    var style = document.createElement('style');
    style.textContent =
        '@keyframes slideIn { from { transform: translateX(100%); opacity: 0; } to { transform: translateX(0); opacity: 1; } }' +
        '@keyframes slideOut { from { transform: translateX(0); opacity: 1; } to { transform: translateX(100%); opacity: 0; } }';
    document.head.appendChild(style);

    window.OpenSecChampions = {
        api: api,
        showNotification: showNotification
    };
})();
