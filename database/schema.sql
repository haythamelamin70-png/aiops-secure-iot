-- AIOps Secure IoT Monitoring - relational schema (PostgreSQL dialect).
-- Generated from backend/models.py; the app creates these tables automatically on any SQLAlchemy-supported database.

CREATE TABLE agent_runs (
	id SERIAL NOT NULL, 
	started_at TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	finished_at TIMESTAMP WITHOUT TIME ZONE, 
	mode VARCHAR(20) NOT NULL, 
	trigger VARCHAR(20) NOT NULL, 
	status VARCHAR(15) NOT NULL, 
	risk_level VARCHAR(10) NOT NULL, 
	summary TEXT NOT NULL, 
	report TEXT NOT NULL, 
	error TEXT NOT NULL, 
	PRIMARY KEY (id)
);

CREATE TABLE alerts (
	id SERIAL NOT NULL, 
	device_id VARCHAR(64), 
	created_at TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	updated_at TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	severity VARCHAR(10) NOT NULL, 
	category VARCHAR(20) NOT NULL, 
	title VARCHAR(160) NOT NULL, 
	message TEXT NOT NULL, 
	source VARCHAR(40) NOT NULL, 
	status VARCHAR(15) NOT NULL, 
	occurrences INTEGER NOT NULL, 
	recommended_action TEXT NOT NULL, 
	PRIMARY KEY (id)
);
CREATE INDEX ix_alerts_status ON alerts (status);
CREATE INDEX ix_alerts_created_at ON alerts (created_at);
CREATE INDEX ix_alerts_device_id ON alerts (device_id);

CREATE TABLE approval_requests (
	id SERIAL NOT NULL, 
	created_at TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	requested_at TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	action VARCHAR(20) NOT NULL, 
	device_id VARCHAR(64) NOT NULL, 
	reason TEXT NOT NULL, 
	evidence TEXT NOT NULL, 
	source VARCHAR(40) NOT NULL, 
	status VARCHAR(15) NOT NULL, 
	decided_at TIMESTAMP WITHOUT TIME ZONE, 
	decided_from VARCHAR(64) NOT NULL, 
	decision_note TEXT NOT NULL, 
	PRIMARY KEY (id)
);
CREATE INDEX ix_approval_requests_device_id ON approval_requests (device_id);
CREATE INDEX ix_approval_requests_status ON approval_requests (status);

CREATE TABLE auth_events (
	id SERIAL NOT NULL, 
	device_id VARCHAR(64) NOT NULL, 
	timestamp TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	source_ip VARCHAR(64) NOT NULL, 
	success BOOLEAN NOT NULL, 
	reason VARCHAR(80) NOT NULL, 
	PRIMARY KEY (id)
);
CREATE INDEX ix_auth_events_timestamp ON auth_events (timestamp);
CREATE INDEX ix_auth_events_device_id ON auth_events (device_id);

CREATE TABLE devices (
	id SERIAL NOT NULL, 
	device_id VARCHAR(64) NOT NULL, 
	name VARCHAR(120) NOT NULL, 
	device_type VARCHAR(40) NOT NULL, 
	zone VARCHAR(60) NOT NULL, 
	location VARCHAR(120) NOT NULL, 
	manufacturer VARCHAR(80) NOT NULL, 
	model VARCHAR(80) NOT NULL, 
	install_date TIMESTAMP WITHOUT TIME ZONE, 
	status VARCHAR(20) NOT NULL, 
	current_firmware VARCHAR(32), 
	temp_min FLOAT NOT NULL, 
	temp_max FLOAT NOT NULL, 
	hum_min FLOAT NOT NULL, 
	hum_max FLOAT NOT NULL, 
	vibration_max FLOAT NOT NULL, 
	health_score FLOAT NOT NULL, 
	last_seen TIMESTAMP WITHOUT TIME ZONE, 
	created_at TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	PRIMARY KEY (id)
);
CREATE UNIQUE INDEX ix_devices_device_id ON devices (device_id);

CREATE TABLE firmware_versions (
	id SERIAL NOT NULL, 
	device_type VARCHAR(40) NOT NULL, 
	version VARCHAR(32) NOT NULL, 
	release_date TIMESTAMP WITHOUT TIME ZONE, 
	is_latest BOOLEAN NOT NULL, 
	is_approved BOOLEAN NOT NULL, 
	is_vulnerable BOOLEAN NOT NULL, 
	cve_ids VARCHAR(255) NOT NULL, 
	checksum_sha256 VARCHAR(64) NOT NULL, 
	notes TEXT NOT NULL, 
	PRIMARY KEY (id), 
	CONSTRAINT uq_fw_type_version UNIQUE (device_type, version)
);
CREATE INDEX ix_firmware_versions_device_type ON firmware_versions (device_type);

CREATE TABLE maintenance_recommendations (
	id SERIAL NOT NULL, 
	device_id VARCHAR(64) NOT NULL, 
	created_at TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	priority VARCHAR(10) NOT NULL, 
	action VARCHAR(200) NOT NULL, 
	reason TEXT NOT NULL, 
	source VARCHAR(40) NOT NULL, 
	status VARCHAR(15) NOT NULL, 
	PRIMARY KEY (id)
);
CREATE INDEX ix_maintenance_recommendations_device_id ON maintenance_recommendations (device_id);

CREATE TABLE seen_nonces (
	nonce VARCHAR(64) NOT NULL, 
	device_id VARCHAR(64) NOT NULL, 
	seen_at TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	PRIMARY KEY (nonce)
);
CREATE INDEX ix_seen_nonces_seen_at ON seen_nonces (seen_at);

CREATE TABLE authentication_status (
	id SERIAL NOT NULL, 
	device_id VARCHAR(64) NOT NULL, 
	api_key_hash VARCHAR(64) NOT NULL, 
	signing_secret VARCHAR(128) NOT NULL, 
	auth_state VARCHAR(20) NOT NULL, 
	key_issued_at TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	key_expires_at TIMESTAMP WITHOUT TIME ZONE, 
	last_auth_at TIMESTAMP WITHOUT TIME ZONE, 
	last_auth_result VARCHAR(40) NOT NULL, 
	total_failures INTEGER NOT NULL, 
	consecutive_failures INTEGER NOT NULL, 
	locked_until TIMESTAMP WITHOUT TIME ZONE, 
	last_nonce VARCHAR(64) NOT NULL, 
	last_source_ip VARCHAR(64) NOT NULL, 
	PRIMARY KEY (id), 
	UNIQUE (device_id), 
	FOREIGN KEY(device_id) REFERENCES devices (device_id) ON DELETE CASCADE
);

CREATE TABLE sensor_readings (
	id SERIAL NOT NULL, 
	device_id VARCHAR(64) NOT NULL, 
	recorded_at TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	received_at TIMESTAMP WITHOUT TIME ZONE NOT NULL, 
	temperature_c FLOAT, 
	humidity_pct FLOAT, 
	battery_pct FLOAT, 
	battery_voltage_v FLOAT, 
	supply_voltage_v FLOAT, 
	current_a FLOAT, 
	vibration_mm_s FLOAT, 
	rssi_dbm FLOAT, 
	internal_temp_c FLOAT, 
	firmware_version VARCHAR(32), 
	tamper_flag BOOLEAN NOT NULL, 
	error_code INTEGER NOT NULL, 
	trusted BOOLEAN DEFAULT true NOT NULL,
	anomaly_flag BOOLEAN NOT NULL, 
	anomaly_score FLOAT NOT NULL, 
	anomaly_reasons TEXT NOT NULL, 
	PRIMARY KEY (id), 
	FOREIGN KEY(device_id) REFERENCES devices (device_id) ON DELETE CASCADE
);
CREATE INDEX ix_readings_device_time ON sensor_readings (device_id, recorded_at);
CREATE INDEX ix_sensor_readings_recorded_at ON sensor_readings (recorded_at);
CREATE INDEX ix_sensor_readings_anomaly_flag ON sensor_readings (anomaly_flag);


CREATE TABLE agent_model_attempts (
    id SERIAL NOT NULL,
    run_id INTEGER NOT NULL UNIQUE REFERENCES agent_runs(id) ON DELETE CASCADE,
    started_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    PRIMARY KEY (id)
);
CREATE INDEX ix_agent_model_attempts_started_at ON agent_model_attempts (started_at);

CREATE TABLE dashboard_credentials (
    digest VARCHAR(64) NOT NULL,
    kind VARCHAR(12) NOT NULL,
    expires_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    PRIMARY KEY (digest)
);
CREATE INDEX ix_dashboard_credentials_expires_at ON dashboard_credentials (expires_at);

CREATE TABLE operator_notes (
    id SERIAL NOT NULL,
    created_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    kind VARCHAR(12) NOT NULL,
    text TEXT NOT NULL,
    rating VARCHAR(12) NOT NULL,
    run_id INTEGER,
    PRIMARY KEY (id)
);
CREATE INDEX ix_operator_notes_created_at ON operator_notes (created_at);

CREATE TABLE assistant_attempts (
    id SERIAL NOT NULL,
    started_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    PRIMARY KEY (id)
);
CREATE INDEX ix_assistant_attempts_started_at ON assistant_attempts (started_at);

CREATE TABLE learning_decisions (
    id SERIAL NOT NULL,
    created_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    feedback_id INTEGER NOT NULL UNIQUE,
    focus VARCHAR(24) NOT NULL,
    PRIMARY KEY (id)
);
CREATE INDEX ix_learning_decisions_created_at ON learning_decisions (created_at);

CREATE TABLE iot_observations (
    id SERIAL NOT NULL,
    gateway_id VARCHAR(64) NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
    fingerprint VARCHAR(64) NOT NULL,
    protocol VARCHAR(12) NOT NULL,
    service_hint VARCHAR(24) NOT NULL,
    first_seen TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    last_seen TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    sightings INTEGER NOT NULL,
    review_status VARCHAR(12) NOT NULL,
    reviewed_at TIMESTAMP WITHOUT TIME ZONE,
    PRIMARY KEY (id),
    CONSTRAINT uq_iot_observation UNIQUE (gateway_id, fingerprint, protocol)
);
CREATE INDEX ix_iot_observations_gateway_id ON iot_observations (gateway_id);
CREATE INDEX ix_iot_observations_last_seen ON iot_observations (last_seen);
