#!/usr/bin/env python
# coding: utf-8

"""
Database storage module for SBOM reports
Automatically stores scan results to MySQL database
"""

import pymysql
from datetime import datetime
from typing import Dict, Any, Optional, Tuple
from pathlib import Path

# MySQL connection details
DB_CONFIG = {
    'host': '10.14.64.11',
    'port': 9838,
    'user': 'u1',
    'password': 'Wne2025++',
    'charset': 'utf8mb4',
    'cursorclass': pymysql.cursors.DictCursor,
    'connect_timeout': 30,
    'read_timeout': 30,
    'write_timeout': 30
}

# Database name
DB_NAME = 'sbom_monitor'


class DatabaseStorage:
    """Handles automatic storage of SBOM reports to MySQL database"""
    
    def __init__(self):
        self.connection: Optional[pymysql.Connection] = None
        self.db_available = False
        
    def _connect(self) -> bool:
        """Connect to MySQL database - reuse existing connection if available"""
        # If already connected, check if connection is still alive
        if self.connection:
            try:
                self.connection.ping(reconnect=False)
                return True
            except:
                # Connection is dead, close it
                try:
                    self.connection.close()
                except:
                    pass
                self.connection = None
        
        try:
            # Connect directly to the database (assume it exists)
            db_config_with_db = DB_CONFIG.copy()
            db_config_with_db['database'] = DB_NAME
            print(f"  [db] Connecting to database: {DB_NAME} at {DB_CONFIG['host']}:{DB_CONFIG['port']}")
            self.connection = pymysql.connect(**db_config_with_db)
            self._create_tables()
            self.db_available = True
            print(f"  [db] Connection successful!")
            return True
        except Exception as e:
            print(f"  [db] ERROR: Could not connect to database: {e}")
            if "max_user_connections" in str(e):
                print(f"  [db] Too many connections! Please close other database connections.")
            print(f"  [db] Check: MySQL server running? Network accessible? Database '{DB_NAME}' exists?")
            print(f"  [db] Scan will continue, but results won't be stored in database")
            self.db_available = False
            return False
    
    def _sanitize_table_name(self, name: str) -> str:
        """Convert repository name/scan_id to a valid MySQL table name"""
        # Remove invalid characters and replace with underscore
        import re
        # Replace invalid characters (anything not alphanumeric or underscore) with underscore
        sanitized = re.sub(r'[^a-zA-Z0-9_]', '_', name)
        # Remove consecutive underscores
        sanitized = re.sub(r'_+', '_', sanitized)
        # Remove leading/trailing underscores
        sanitized = sanitized.strip('_')
        # Limit length to 64 characters (MySQL table name limit)
        sanitized = sanitized[:64]
        # Ensure it starts with a letter or underscore
        if sanitized and not sanitized[0].isalpha() and sanitized[0] != '_':
            sanitized = '_' + sanitized
        # Ensure it's not empty
        if not sanitized:
            sanitized = 'scan_' + name[:50] if len(name) > 50 else 'scan_' + name
            sanitized = re.sub(r'[^a-zA-Z0-9_]', '_', sanitized)[:64]
        return sanitized
    
    def _create_table_for_scan(self, table_name: str) -> bool:
        """Create a table for a specific scan/repository"""
        if not self.connection:
            return False
        
        try:
            with self.connection.cursor() as cursor:
                # Create table with the same schema as sbom_report
                cursor.execute(f"""
                    CREATE TABLE IF NOT EXISTS `{table_name}` (
                        id BIGINT(20) AUTO_INCREMENT PRIMARY KEY,
                        scan_id_target VARCHAR(500) NOT NULL,
                        timestamp DATETIME NOT NULL,
                        package VARCHAR(500),
                        version VARCHAR(255),
                        type VARCHAR(100),
                        vulnerability_id VARCHAR(255),
                        severity VARCHAR(50),
                        fixed_version VARCHAR(255),
                        INDEX idx_scan_id_target (scan_id_target(255)),
                        INDEX idx_timestamp (timestamp),
                        INDEX idx_severity (severity),
                        INDEX idx_package (package(255))
                    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
                """)
                
                self.connection.commit()
                return True
        except Exception as e:
            print(f"  [db] Warning: Failed to create table '{table_name}': {e}")
            return False
    
    def _parse_timestamp(self, timestamp_str: str) -> datetime:
        """Parse ISO format timestamp to datetime"""
        try:
            # Remove microseconds if present
            if '.' in timestamp_str:
                timestamp_str = timestamp_str.split('.')[0]
            return datetime.fromisoformat(timestamp_str.replace('T', ' '))
        except:
            return datetime.now()
    
    def store_report(self, report_data: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
        """Store report data in MySQL database - creates a new table for each repository/scan
        Returns: (success: bool, table_name: str or None)
        """
        # Try to connect if not already connected
        if not self.connection or not self.db_available:
            if not self._connect():
                return False, None
        
        if not self.connection:
            return False, None
        
        try:
            scan_id = report_data.get('scan_id')
            target = report_data.get('target', '')
            
            if not scan_id:
                print("  [db] Error: scan_id is required in report data")
                return False, None
            
            # Generate table name from scan_id (which is based on repository name)
            # scan_id is already sanitized (e.g., "opencv-opencv", "bmaroti9-Overmorrow")
            table_name = self._sanitize_table_name(scan_id)
            
            # Create table for this scan if it doesn't exist
            if not self._create_table_for_scan(table_name):
                print(f"  [db] Error: Could not create table '{table_name}'")
                return False, None
            
            print(f"  [db] Using table: {table_name}")
            
            # Parse timestamp
            timestamp = self._parse_timestamp(report_data.get('timestamp', datetime.now().isoformat()))
            
            # Combine scan_id and target for scan_id_target field
            scan_id_target = f"{scan_id}|{target}"[:500]  # Limit to 500 chars
            
            with self.connection.cursor() as cursor:
                # Get packages from report
                packages = report_data.get('packages', [])
                
                # Store only packages WITH vulnerabilities in sbom_report table
                report_values = []
                packages_stored = 0
                
                for pkg in packages:
                    pkg_name = pkg.get('package', '')
                    pkg_version = pkg.get('version', '')
                    pkg_type = pkg.get('type', '')
                    severity = pkg.get('severity', 'None')
                    vulnerability_id = pkg.get('vulnerability_id', 'None')
                    fixed_version = pkg.get('fixed_version', 'N/A')
                    
                    # Only store packages that have vulnerabilities
                    if vulnerability_id and vulnerability_id != 'None' and vulnerability_id != 'N/A':
                        # Convert 'None' strings to None for database
                        if severity == 'None':
                            severity = None
                        if fixed_version == 'N/A' or fixed_version == 'Not available':
                            fixed_version = None
                        
                        report_values.append((
                            scan_id_target,  # scan_id_target
                            timestamp,  # timestamp
                            pkg_name[:500] if len(pkg_name) > 500 else pkg_name,  # package (max 500)
                            pkg_version[:255] if len(pkg_version) > 255 else pkg_version,  # version (max 255)
                            pkg_type[:100] if len(pkg_type) > 100 else pkg_type,  # type (max 100)
                            vulnerability_id[:255] if len(vulnerability_id) > 255 else vulnerability_id,  # vulnerability_id (max 255)
                            severity[:50] if severity and len(severity) > 50 else severity,  # severity (max 50)
                            fixed_version[:255] if fixed_version and len(fixed_version) > 255 else fixed_version  # fixed_version (max 255)
                        ))
                        packages_stored += 1
                
                # If no vulnerabilities found, don't store anything (or store a summary row)
                if not report_values:
                    print(f"  [db] No vulnerabilities found - nothing to store in database")
                    packages_stored = 0
                
                # Insert all records (only if there are vulnerabilities)
                if report_values:
                    cursor.executemany(f"""
                        INSERT INTO `{table_name}` (
                            scan_id_target, timestamp, package, version, type, 
                            vulnerability_id, severity, fixed_version
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                    """, report_values)
                    self.connection.commit()
                    print(f"  [db] [OK] Stored report '{scan_id}' in table '{table_name}' ({packages_stored} vulnerability records)")
                    return True, table_name
                else:
                    # No vulnerabilities to store
                    print(f"  [db] [OK] Report '{scan_id}' processed - no vulnerabilities found (table '{table_name}' created but empty)")
                    return True, table_name
                
        except Exception as e:
            if self.connection:
                self.connection.rollback()
            print(f"  [db] Error: Failed to store report: {e}")
            import traceback
            traceback.print_exc()
            return False, None
    
    def close(self):
        """Close database connection"""
        if self.connection:
            try:
                self.connection.close()
            except:
                pass
            finally:
                self.connection = None
                self.db_available = False


# Global database storage instance
_db_storage = None

def get_db_storage() -> DatabaseStorage:
    """Get or create global database storage instance"""
    global _db_storage
    if _db_storage is None:
        _db_storage = DatabaseStorage()
    return _db_storage

