document.addEventListener('DOMContentLoaded', function() {
    // Attack type pie chart (if canvas exists)
    const ctx = document.getElementById('attackChart');
    if (ctx) {
        // data passed from template via data attributes
        const labels = JSON.parse(ctx.dataset.labels || '[]');
        const counts = JSON.parse(ctx.dataset.counts || '[]');
        new Chart(ctx, {
            type: 'doughnut',
            data: {
                labels: labels,
                datasets: [{
                    data: counts,
                    backgroundColor: ['#f43f5e', '#fb923c', '#fbbf24', '#34d399'],
                    borderColor: '#1e293b'
                }]
            },
            options: {
                responsive: true,
                plugins: {
                    legend: { labels: { color: '#cbd5e1' } }
                }
            }
        });
    }

    // Auto-refresh recent attacks every 5 seconds
    function loadRecentAttacks() {
        fetch('/api/attack_data')
            .then(res => res.json())
            .then(data => {
                const tbody = document.querySelector('#recentAttacks tbody');
                if (tbody) {
                    tbody.innerHTML = data.map(a => `
                        <tr>
                            <td>${a.time}</td>
                            <td>${a.ip}</td>
                            <td>${a.type}</td>
                            <td>${a.path}</td>
                        </tr>
                    `).join('');
                }
            });
    }
    loadRecentAttacks();
    setInterval(loadRecentAttacks, 5000);
});