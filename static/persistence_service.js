/**
 * Persistence Service for Cyber Security Scanner
 * Handles saving and restoring form data to/from localStorage
 * to ensure that data is not lost during navigation or refreshes.
 */
const PersistenceService = {
    saveForm(formId) {
        const form = document.getElementById(formId);
        if (!form) return;

        const formData = new FormData(form);
        const data = {};
        formData.forEach((value, key) => {
            // Don't save sensitive data or checkboxes that are handled globally
            if (key !== 'settings_key_example') {
                data[key] = value;
            }
        });

        localStorage.setItem(`form_data_${formId}`, JSON.stringify(data));
        console.log(`[PERSISTENCE] Saved data for ${formId}`);
    },

    restoreForm(formId) {
        const form = document.getElementById(formId);
        if (!form) return;

        const saved = localStorage.getItem(`form_data_${formId}`);
        if (!saved) return;

        try {
            const data = JSON.parse(saved);
            Object.keys(data).forEach(key => {
                const input = form.querySelector(`[name="${key}"]`);
                if (input) {
                    if (input.type === 'checkbox') {
                        input.checked = data[key] === 'on';
                    } else {
                        input.value = data[key];
                        // Special hook for scan mode UI synchronization
                        if (key === 'scan_mode' && typeof window.setScanMode === 'function') {
                            window.setScanMode(data[key]);
                        }
                    }
                }
            });
            console.log(`[PERSISTENCE] Restored data for ${formId}`);
        } catch (e) {
            console.error('[PERSISTENCE] Failed to restore data', e);
        }
    },

    initAutoSave(formId) {
        const form = document.getElementById(formId);
        if (!form) return;

        this.restoreForm(formId);

        form.addEventListener('input', () => {
            clearTimeout(this.saveTimeout);
            this.saveTimeout = setTimeout(() => this.saveForm(formId), 500);
        });
    }
};

// Global initializer
window.addEventListener('contentUpdated', () => {
    // Automatically hook into known forms
    ['scanForm', 'settingsForm'].forEach(id => PersistenceService.initAutoSave(id));
});
