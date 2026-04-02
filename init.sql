-- PostgreSQL initialization script for OVERWATCH

-- Create database (run as postgres user)
CREATE DATABASE overwatch;
\c overwatch;

-- Enable UUID extension
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- Users table (for authentication)
CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    username VARCHAR(50) UNIQUE NOT NULL,
    email VARCHAR(255) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(20) DEFAULT 'analyst',
    api_key VARCHAR(64) UNIQUE,
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_login TIMESTAMP,
    permissions JSONB DEFAULT '{}'
);

-- Scan results table
CREATE TABLE scan_results (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    target VARCHAR(255) NOT NULL,
    tool VARCHAR(50) NOT NULL,
    scan_type VARCHAR(50),
    result JSONB NOT NULL,
    findings_count INTEGER DEFAULT 0,
    critical_findings INTEGER DEFAULT 0,
    high_findings INTEGER DEFAULT 0,
    medium_findings INTEGER DEFAULT 0,
    low_findings INTEGER DEFAULT 0,
    duration_seconds INTEGER,
    user_id UUID REFERENCES users(id),
    status VARCHAR(20) DEFAULT 'completed',
    error_message TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_scan_results_target (target),
    INDEX idx_scan_results_tool (tool),
    INDEX idx_scan_results_created_at (created_at)
);

-- Findings table (normalized from scan results)
CREATE TABLE findings (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    scan_id UUID REFERENCES scan_results(id),
    finding_id VARCHAR(100) NOT NULL,
    title VARCHAR(500) NOT NULL,
    description TEXT,
    severity VARCHAR(20) NOT NULL,
    category VARCHAR(50),
    target VARCHAR(255),
    port INTEGER,
    protocol VARCHAR(20),
    cve TEXT[],
    cvss_score DECIMAL(3,1),
    evidence JSONB,
    remediation TEXT,
    references TEXT[],
    raw_data JSONB,
    status VARCHAR(20) DEFAULT 'open',
    assigned_to UUID REFERENCES users(id),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_findings_severity (severity),
    INDEX idx_findings_category (category),
    INDEX idx_findings_status (status),
    INDEX idx_findings_target (target),
    INDEX idx_findings_cve (cve)
);

-- Audio analysis results
CREATE TABLE audio_analysis (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    file_path VARCHAR(500) NOT NULL,
    transcript TEXT,
    speakers JSONB,
    emotions JSONB,
    security_flags JSONB,
    metadata JSONB,
    processing_time DECIMAL(10,2),
    source VARCHAR(50),
    user_id UUID REFERENCES users(id),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_audio_analysis_source (source),
    INDEX idx_audio_analysis_created_at (created_at)
);

-- Telecom analysis results
CREATE TABLE telecom_analysis (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    pcap_path VARCHAR(500),
    analysis_type VARCHAR(50),
    signaling_data JSONB,
    audio_streams JSONB,
    security_findings JSONB,
    call_records JSONB,
    metadata JSONB,
    user_id UUID REFERENCES users(id),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_telecom_analysis_type (analysis_type),
    INDEX idx_telecom_analysis_created_at (created_at)
);

-- Alerts table
CREATE TABLE alerts (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    message TEXT NOT NULL,
    severity VARCHAR(20) NOT NULL,
    source VARCHAR(50),
    data JSONB,
    acknowledged BOOLEAN DEFAULT FALSE,
    acknowledged_by UUID REFERENCES users(id),
    acknowledged_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_alerts_severity (severity),
    INDEX idx_alerts_acknowledged (acknowledged),
    INDEX idx_alerts_created_at (created_at)
);

-- Task queue tracking
CREATE TABLE celery_tasks (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    task_id VARCHAR(255) UNIQUE NOT NULL,
    task_name VARCHAR(100) NOT NULL,
    status VARCHAR(20) DEFAULT 'pending',
    args JSONB,
    kwargs JSONB,
    result JSONB,
    traceback TEXT,
    started_at TIMESTAMP,
    completed_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_celery_tasks_task_id (task_id),
    INDEX idx_celery_tasks_status (status),
    INDEX idx_celery_tasks_created_at (created_at)
);

-- Audit log
CREATE TABLE audit_log (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID REFERENCES users(id),
    action VARCHAR(100) NOT NULL,
    resource_type VARCHAR(50),
    resource_id VARCHAR(100),
    details JSONB,
    ip_address INET,
    user_agent TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_audit_log_user_id (user_id),
    INDEX idx_audit_log_action (action),
    INDEX idx_audit_log_created_at (created_at)
);

-- Configuration table
CREATE TABLE configuration (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    key VARCHAR(100) UNIQUE NOT NULL,
    value JSONB NOT NULL,
    description TEXT,
    is_secret BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_configuration_key (key)
);

-- API keys table
CREATE TABLE api_keys (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    key_hash VARCHAR(255) UNIQUE NOT NULL,
    name VARCHAR(100) NOT NULL,
    user_id UUID REFERENCES users(id),
    permissions JSONB DEFAULT '{}',
    expires_at TIMESTAMP,
    last_used TIMESTAMP,
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_api_keys_key_hash (key_hash),
    INDEX idx_api_keys_user_id (user_id)
);

-- Create views for reporting
CREATE VIEW daily_scan_stats AS
SELECT 
    DATE(created_at) as scan_date,
    COUNT(*) as total_scans,
    SUM(findings_count) as total_findings,
    SUM(critical_findings) as critical_findings,
    SUM(high_findings) as high_findings,
    AVG(duration_seconds) as avg_duration
FROM scan_results
GROUP BY DATE(created_at);

CREATE VIEW open_findings_by_severity AS
SELECT 
    severity,
    COUNT(*) as count,
    ARRAY_AGG(DISTINCT category) as categories,
    AVG(cvss_score) as avg_cvss
FROM findings
WHERE status = 'open'
GROUP BY severity;

-- Create functions
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = CURRENT_TIMESTAMP;
    RETURN NEW;
END;
$$ language 'plpgsql';

-- Create triggers for updated_at
CREATE TRIGGER update_users_updated_at BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_findings_updated_at BEFORE UPDATE ON findings
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TRIGGER update_configuration_updated_at BEFORE UPDATE ON configuration
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

-- Insert default admin user (password: admin123 - change in production!)
INSERT INTO users (username, email, password_hash, role) 
VALUES (
    'admin',
    'admin@overwatch.local',
    -- bcrypt hash for 'admin123'
    '$2b$12$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36WQoeG6Lruj3vjPGga31lW',
    'admin'
);

-- Insert default configuration
INSERT INTO configuration (key, value, description) VALUES
('scan.default_ports', '["1-10000"]', 'Default port range for scans'),
('scan.timeout_seconds', '300', 'Default timeout for scans'),
('alert.threshold_critical', '10', 'Critical findings threshold'),
('alert.threshold_high', '50', 'High findings threshold'),
('retention.days', '30', 'Data retention period in days'),
('api.rate_limit', '{"per_minute": 60, "per_hour": 1000}', 'API rate limiting'),
('tsf.max_file_size_mb', '1024', 'Maximum PCAP file size in MB');

-- Create indexes for performance
CREATE INDEX idx_findings_scan_id ON findings(scan_id);
CREATE INDEX idx_audio_analysis_user_id ON audio_analysis(user_id);
CREATE INDEX idx_telecom_analysis_user_id ON telecom_analysis(user_id);
CREATE INDEX idx_alerts_created_at_severity ON alerts(created_at, severity);

-- Grant permissions (adjust as needed)
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO overwatch;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO overwatch;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO overwatch;

-- Create read-only role for reporting
CREATE ROLE overwatch_readonly;
GRANT CONNECT ON DATABASE overwatch TO overwatch_readonly;
GRANT USAGE ON SCHEMA public TO overwatch_readonly;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO overwatch_readonly;
GRANT SELECT ON ALL SEQUENCES IN SCHEMA public TO overwatch_readonly;
