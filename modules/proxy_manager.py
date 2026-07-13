"""
Advanced Proxy Management System
Provides enterprise-grade proxy functionality with health checking,
rotation, validation, and comprehensive error handling.
"""

import requests
import socket
import time
import logging
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass
from enum import Enum
import concurrent.futures
from urllib.parse import urlparse

# Check for PySocks
try:
    import socks
    HAS_SOCKS = True
except ImportError:
    HAS_SOCKS = False

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class ProxyType(Enum):
    """Supported proxy types"""
    HTTP = "http"
    HTTPS = "https"
    SOCKS4 = "socks4"
    SOCKS5 = "socks5"


class ProxyStatus(Enum):
    """Proxy health status"""
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    OFFLINE = "offline"
    UNTESTED = "untested"


@dataclass
class ProxyMetrics:
    """Metrics for a proxy connection"""
    response_time: float
    success_rate: float
    last_check: float
    total_requests: int
    failed_requests: int
    status: ProxyStatus


@dataclass
class ProxyConfig:
    """Proxy configuration"""
    url: str
    proxy_type: ProxyType
    username: Optional[str] = None
    password: Optional[str] = None
    metrics: Optional[ProxyMetrics] = None
    
    def to_dict(self) -> Dict[str, str]:
        """Convert to requests-compatible proxy dict"""
        proxy_url = self.url
        if self.username and self.password:
            parsed = urlparse(proxy_url)
            proxy_url = f"{parsed.scheme}://{self.username}:{self.password}@{parsed.netloc}"
        
        return {
            "http": proxy_url,
            "https": proxy_url
        }


class ProxyManager:
    """
    Enterprise-grade proxy management system.
    
    Features:
    - Health monitoring
    - Automatic failover
    - Performance tracking
    - Multi-proxy rotation
    """
    
    def __init__(self):
        self.proxies: List[ProxyConfig] = []
        self.active_proxy: Optional[ProxyConfig] = None
        self.health_check_interval = 300  # 5 minutes
        self.last_health_check = 0
        
    def add_proxy(self, proxy_url: str, username: str = None, password: str = None) -> bool:
        """
        Add a proxy to the pool.
        
        Args:
            proxy_url: Proxy URL (e.g., http://proxy.com:8080 or socks5://127.0.0.1:9050)
            username: Optional authentication username
            password: Optional authentication password
            
        Returns:
            True if proxy was added successfully
        """
        try:
            parsed = urlparse(proxy_url)
            
            # Determine proxy type
            scheme = parsed.scheme.lower()
            if scheme in ['http', 'https']:
                proxy_type = ProxyType.HTTP
            elif scheme == 'socks4':
                proxy_type = ProxyType.SOCKS4
            elif scheme == 'socks5':
                proxy_type = ProxyType.SOCKS5
            else:
                logger.error(f"Unsupported proxy type: {scheme}")
                return False
            
            # Check SOCKS support
            if proxy_type in [ProxyType.SOCKS4, ProxyType.SOCKS5] and not HAS_SOCKS:
                logger.error("SOCKS proxy requested but PySocks is not installed")
                return False
            
            # Initialize metrics
            metrics = ProxyMetrics(
                response_time=0.0,
                success_rate=0.0,
                last_check=0.0,
                total_requests=0,
                failed_requests=0,
                status=ProxyStatus.UNTESTED
            )
            
            proxy_config = ProxyConfig(
                url=proxy_url,
                proxy_type=proxy_type,
                username=username,
                password=password,
                metrics=metrics
            )
            
            self.proxies.append(proxy_config)
            logger.info(f"Added proxy: {proxy_url} (Type: {proxy_type.value})")
            return True
            
        except Exception as e:
            logger.error(f"Failed to add proxy {proxy_url}: {e}")
            return False
    
    def health_check(self, proxy: ProxyConfig, timeout: int = 10) -> Tuple[bool, float, str]:
        """
        Perform comprehensive health check on a proxy.
        
        Args:
            proxy: ProxyConfig to check
            timeout: Request timeout in seconds
            
        Returns:
            Tuple of (is_healthy, response_time, error_message)
        """
        test_urls = [
            "https://api.ipify.org?format=json",  # IP check
            "https://www.google.com",              # General connectivity
            "https://httpbin.org/ip"               # Alternative IP check
        ]
        
        start_time = time.time()
        
        try:
            proxy_dict = proxy.to_dict()
            
            # Try each test URL
            for test_url in test_urls:
                try:
                    response = requests.get(
                        test_url,
                        proxies=proxy_dict,
                        timeout=timeout,
                        verify=False
                    )
                    
                    if response.status_code == 200:
                        response_time = time.time() - start_time
                        
                        # Try to get IP from response for verification
                        try:
                            data = response.json()
                            ip = data.get('ip', data.get('origin', 'Unknown'))
                            logger.info(f"Proxy {proxy.url} is healthy (IP: {ip}, {response_time:.2f}s)")
                        except:
                            logger.info(f"Proxy {proxy.url} is healthy ({response_time:.2f}s)")
                        
                        return True, response_time, ""
                        
                except requests.exceptions.ProxyError as e:
                    logger.warning(f"Proxy error for {proxy.url}: {e}")
                    continue
                except requests.exceptions.Timeout:
                    logger.warning(f"Timeout for {proxy.url}")
                    continue
            
            # All test URLs failed
            response_time = time.time() - start_time
            error_msg = "All health check endpoints failed"
            return False, response_time, error_msg
            
        except Exception as e:
            response_time = time.time() - start_time
            error_msg = str(e)
            logger.error(f"Health check failed for {proxy.url}: {error_msg}")
            return False, response_time, error_msg
    
    def update_proxy_metrics(self, proxy: ProxyConfig, success: bool, response_time: float):
        """Update proxy performance metrics"""
        if not proxy.metrics:
            return
        
        proxy.metrics.total_requests += 1
        if not success:
            proxy.metrics.failed_requests += 1
        
        proxy.metrics.response_time = response_time
        proxy.metrics.success_rate = (
            (proxy.metrics.total_requests - proxy.metrics.failed_requests) / 
            proxy.metrics.total_requests * 100
        )
        proxy.metrics.last_check = time.time()
    
    def select_best_proxy(self) -> Optional[ProxyConfig]:
        """
        Select the best performing healthy proxy.
        
        Returns:
            Best ProxyConfig or None
        """
        if not self.proxies:
            return None
        
        # Perform health checks if needed
        current_time = time.time()
        if current_time - self.last_health_check > self.health_check_interval:
            self.run_health_checks()
            self.last_health_check = current_time
        
        # Filter healthy proxies
        healthy_proxies = [
            p for p in self.proxies 
            if p.metrics and p.metrics.status == ProxyStatus.HEALTHY
        ]
        
        if not healthy_proxies:
            # Try degraded proxies
            healthy_proxies = [
                p for p in self.proxies 
                if p.metrics and p.metrics.status == ProxyStatus.DEGRADED
            ]
        
        if not healthy_proxies:
            logger.warning("No healthy proxies available")
            return None
        
        # Sort by success rate and response time
        healthy_proxies.sort(
            key=lambda p: (p.metrics.success_rate, -p.metrics.response_time),
            reverse=True
        )
        
        return healthy_proxies[0]
    
    def run_health_checks(self, max_workers: int = 5):
        """Run health checks on all proxies in parallel"""
        logger.info(f"Running health checks on {len(self.proxies)} proxies...")
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {
                executor.submit(self.health_check, proxy): proxy 
                for proxy in self.proxies
            }
            
            for future in concurrent.futures.as_completed(futures):
                proxy = futures[future]
                try:
                    is_healthy, response_time, error_msg = future.result()
                    
                    if not proxy.metrics:
                        proxy.metrics = ProxyMetrics(
                            response_time=response_time,
                            success_rate=100.0 if is_healthy else 0.0,
                            last_check=time.time(),
                            total_requests=1,
                            failed_requests=0 if is_healthy else 1,
                            status=ProxyStatus.UNTESTED
                        )
                    
                    # Update status
                    if is_healthy:
                        proxy.metrics.status = ProxyStatus.HEALTHY
                    elif response_time < 10:
                        proxy.metrics.status = ProxyStatus.DEGRADED
                    else:
                        proxy.metrics.status = ProxyStatus.OFFLINE
                    
                    self.update_proxy_metrics(proxy, is_healthy, response_time)
                    
                except Exception as e:
                    logger.error(f"Health check exception for {proxy.url}: {e}")
                    if proxy.metrics:
                        proxy.metrics.status = ProxyStatus.OFFLINE
    
    def get_proxy_dict(self) -> Optional[Dict[str, str]]:
        """
        Get the best proxy as a requests-compatible dict.
        
        Returns:
            Proxy dictionary or None
        """
        if not self.active_proxy:
            self.active_proxy = self.select_best_proxy()
        
        if self.active_proxy:
            return self.active_proxy.to_dict()
        
        return None
    
    def get_status_report(self) -> Dict:
        """Generate comprehensive status report"""
        report = {
            "total_proxies": len(self.proxies),
            "healthy_proxies": 0,
            "degraded_proxies": 0,
            "offline_proxies": 0,
            "untested_proxies": 0,
            "active_proxy": None,
            "proxies": []
        }
        
        for proxy in self.proxies:
            proxy_info = {
                "url": proxy.url,
                "type": proxy.proxy_type.value,
                "status": "Unknown"
            }
            
            if proxy.metrics:
                proxy_info.update({
                    "status": proxy.metrics.status.value,
                    "response_time": f"{proxy.metrics.response_time:.2f}s",
                    "success_rate": f"{proxy.metrics.success_rate:.1f}%",
                    "total_requests": proxy.metrics.total_requests,
                    "failed_requests": proxy.metrics.failed_requests
                })
                
                # Count by status
                if proxy.metrics.status == ProxyStatus.HEALTHY:
                    report["healthy_proxies"] += 1
                elif proxy.metrics.status == ProxyStatus.DEGRADED:
                    report["degraded_proxies"] += 1
                elif proxy.metrics.status == ProxyStatus.OFFLINE:
                    report["offline_proxies"] += 1
                else:
                    report["untested_proxies"] += 1
            
            report["proxies"].append(proxy_info)
        
        if self.active_proxy:
            report["active_proxy"] = self.active_proxy.url
        
        return report


# Global proxy manager instance
_proxy_manager = ProxyManager()


def configure_proxy(proxy_url: str, username: str = None, password: str = None) -> bool:
    """
    Configure a proxy for use.
    
    Args:
        proxy_url: Proxy URL
        username: Optional username
        password: Optional password
        
    Returns:
        True if successful
    """
    return _proxy_manager.add_proxy(proxy_url, username, password)


def get_proxy() -> Optional[Dict[str, str]]:
    """Get the active proxy configuration"""
    return _proxy_manager.get_proxy_dict()


def run_proxy_health_checks():
    """Trigger health checks on all configured proxies"""
    _proxy_manager.run_health_checks()


def get_proxy_status() -> Dict:
    """Get comprehensive proxy status report"""
    return _proxy_manager.get_status_report()


def setup_socks_proxy(proxy_type: str, host: str, port: int, username: str = None, password: str = None):
    """
    Configure SOCKS proxy for raw socket connections.
    
    Args:
        proxy_type: 'socks4' or 'socks5'
        host: Proxy hostname
        port: Proxy port
        username: Optional username
        password: Optional password
    """
    if not HAS_SOCKS:
        raise ImportError("PySocks is required for SOCKS proxy support. Install with: pip install PySocks")
    
    if proxy_type.lower() == 'socks5':
        socks.set_default_proxy(socks.SOCKS5, host, port, username=username, password=password)
    elif proxy_type.lower() == 'socks4':
        socks.set_default_proxy(socks.SOCKS4, host, port, username=username, password=password)
    else:
        raise ValueError(f"Unsupported proxy type: {proxy_type}")
    
    socket.socket = socks.socksocket
    logger.info(f"SOCKS proxy configured: {proxy_type}://{host}:{port}")
