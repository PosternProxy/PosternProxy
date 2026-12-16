CREATE TRIGGER system_error_page_insert AFTER INSERT ON settings
WHEN NEW.key IN ('error_page_502', 'error_page_503')
BEGIN
    UPDATE server_config_state SET desired_revision=desired_revision+1, status='queued', error='', updated_at=datetime('now');
END;

CREATE TRIGGER system_error_page_update AFTER UPDATE ON settings
WHEN NEW.key IN ('error_page_502', 'error_page_503') AND NEW.value != OLD.value
BEGIN
    UPDATE server_config_state SET desired_revision=desired_revision+1, status='queued', error='', updated_at=datetime('now');
END;

CREATE TRIGGER system_error_page_delete AFTER DELETE ON settings
WHEN OLD.key IN ('error_page_502', 'error_page_503')
BEGIN
    UPDATE server_config_state SET desired_revision=desired_revision+1, status='queued', error='', updated_at=datetime('now');
END;
