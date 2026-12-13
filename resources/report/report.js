(() => {
    const root = document.documentElement;
    const theme = document.querySelector('#theme');
    theme.onclick = () => {
        const light = root.dataset.theme !== 'light';
        root.dataset.theme = light ? 'light' : 'dark';
        theme.setAttribute('aria-label', light ? 'Switch to dark theme' : 'Switch to light theme');
    };

    const nav = document.querySelector('nav');
    const tabs = [...nav.querySelectorAll('a')];
    const panels = [...document.querySelectorAll('.panel')];
    const findings = [...document.querySelectorAll('.finding')];
    const expand = document.querySelector('#expand');
    function updateExpansion() {
        if (!expand) return;
        const visible = findings.filter(row => !row.hidden);
        expand.hidden = panels[0].hidden || visible.length < 2;
        const allOpen = visible.every(row => row.open);
        expand.classList.toggle('collapse', allOpen);
        expand.querySelector('span').textContent = allOpen ? 'Collapse all' : 'Expand all';
    }
    // Keep every fix visible in readers without JavaScript.
    findings.slice(1).forEach(row => row.open = false);
    if (expand) {
        // Batch toggle events from bulk changes into a single update.
        let frame;
        panels[0].addEventListener('toggle', () => {
            cancelAnimationFrame(frame);
            frame = requestAnimationFrame(updateExpansion);
        }, true);
        expand.onclick = () => {
            const visible = findings.filter(row => !row.hidden);
            const open = visible.some(row => !row.open);
            visible.forEach(row => row.open = open);
            updateExpansion();
        };
    }

    function selectTab(active) {
        tabs.forEach((tab, index) => {
            const selected = tab === active;
            tab.setAttribute('aria-selected', selected);
            tab.tabIndex = selected ? 0 : -1;
            panels[index].hidden = !selected;
        });
        updateExpansion();
    }
    nav.setAttribute('role', 'tablist');
    tabs.forEach((tab, index) => {
        tab.setAttribute('role', 'tab');
        tab.setAttribute('aria-controls', panels[index].id);
        panels[index].setAttribute('role', 'tabpanel');
        panels[index].tabIndex = 0;
        tab.onclick = event => {
            event.preventDefault();
            selectTab(tab);
        };
        tab.onkeydown = event => {
            const next = {
                ArrowLeft: (index + tabs.length - 1) % tabs.length,
                ArrowRight: (index + 1) % tabs.length,
                Home: 0,
                End: tabs.length - 1,
            }[event.key];
            if (next === undefined) return;
            event.preventDefault();
            selectTab(tabs[next]);
            tabs[next].focus();
        };
    });
    const initial = findings.length ? '#tab-findings' : '#tab-coverage';
    selectTab(document.querySelector(document.querySelector('.gate-2') ? '#tab-errors' : initial));
    const search = document.querySelector('input[type=search]');
    if (search) {
        const severity = document.querySelector('#severity');
        const audit = document.querySelector('#audit');
        const gate = document.querySelector('#gateOnly');
        const results = document.querySelector('.results');
        const levels = document.querySelectorAll('.legend button');
        const list = document.querySelector('.findings-list');
        const groups = findings.map(row => ({
            row,
            label: row.querySelector('.instances span'),
            text: [row.dataset.source, ...Array.from(row.querySelectorAll('summary, .fix, .rule'), el => el.textContent)]
                .join(' ').toLowerCase(),
            occurrences: [...row.querySelectorAll('.occurrence')].map(el => ({
                el,
                count: Number(el.dataset.count || 1),
                text: [el.querySelector('.copy')?.dataset.hash, ...Array.from(el.querySelectorAll('p, code'), part => part.textContent)]
                    .join(' ').toLowerCase(),
            })),
        }));

        function filter(printing = false) {
            const query = printing ? '' : search.value.trim().toLowerCase();
            const failuresOnly = gate?.getAttribute('aria-pressed') === 'true';
            let count = 0;
            groups.forEach(({ row, label, text, occurrences }) => {
                const excluded = !printing && (
                    (severity.value && !row.classList.contains(severity.value))
                    || (audit.value && row.dataset.source !== audit.value)
                    || (failuresOnly && row.dataset.fails !== '1')
                );
                const groupMatch = text.includes(query);
                let matches = 0;
                occurrences.forEach(item => {
                    item.el.hidden = excluded || !(groupMatch || item.text.includes(query));
                    if (!item.el.hidden) matches += item.count;
                });
                row.hidden = matches === 0;
                if (label && occurrences.length > 1) {
                    label.textContent = matches === occurrences.length
                        ? matches + ' occurrences'
                        : matches + ' of ' + occurrences.length + ' occurrences';
                }
                count += matches;
            });
            list.hidden = count === 0;
            results.hidden = !(query || severity.value || audit.value || failuresOnly);
            results.querySelector('span').textContent = count === 1 ? '1 matching finding' : count + ' matching findings';
            levels.forEach(button => button.setAttribute('aria-pressed', severity.value === button.dataset.level));
            updateExpansion();
        }
        levels.forEach(button => {
            if (button.dataset.count === '0') return;
            button.disabled = false;
            button.title = 'Filter by ' + button.dataset.level + ' severity';
            button.setAttribute('aria-pressed', 'false');
            button.onclick = () => {
                selectTab(tabs[0]);
                severity.value = severity.value === button.dataset.level ? '' : button.dataset.level;
                filter();
            };
        });
        search.oninput = severity.onchange = audit.onchange = () => filter();
        gate?.addEventListener('click', () => {
            gate.setAttribute('aria-pressed', gate.getAttribute('aria-pressed') !== 'true');
            filter();
        });
        document.querySelector('#reset').onclick = () => {
            search.value = severity.value = audit.value = '';
            gate?.setAttribute('aria-pressed', 'false');
            filter();
            search.focus();
        };
        window.addEventListener('beforeprint', () => filter(true));
        window.addEventListener('afterprint', () => filter());
        document.addEventListener('keydown', event => {
            if (event.key !== '/' || event.ctrlKey || event.metaKey || event.altKey || event.target.matches('input,select')) return;
            event.preventDefault();
            selectTab(tabs[0]);
            search.focus();
        });
    }

    document.querySelectorAll('.copy').forEach(button => {
        button.onclick = async () => {
            try {
                await navigator.clipboard.writeText(button.dataset.hash);
                button.classList.add('copied');
                button.querySelector('span').textContent = 'Copied';
                setTimeout(() => {
                    button.classList.remove('copied');
                    button.querySelector('span').textContent = 'Copy fingerprint';
                }, 1800);
            } catch {
                window.prompt('Copy fingerprint', button.dataset.hash);
            }
        };
    });

    // Include collapsed groups in printed reports, then restore the reader's view.
    let closed = [];
    window.onbeforeprint = () => {
        closed = findings.filter(row => !row.open);
        closed.forEach(row => row.open = true);
    };
    window.onafterprint = () => closed.forEach(row => row.open = false);
    document.querySelector('#print').onclick = () => window.print();
    root.classList.add('js');
})();
