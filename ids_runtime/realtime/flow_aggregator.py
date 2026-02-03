"""
Flow Aggregator Module
Aggregates packets into network flows based on 5-tuple
"""
from collections import defaultdict
import threading
import time
import logging


class FlowAggregator:
    def __init__(self, flow_timeout=60, flow_check_interval=10, 
                 callback=None, bidirectional=True,
                 early_emit_threshold=50, early_emit_interval=5):
        """
        Initialize flow aggregator
        
        Args:
            flow_timeout: Timeout in seconds for flow expiration
            flow_check_interval: Interval for checking expired flows
            callback: Callback function for completed flows
            bidirectional: Whether to track bidirectional flows
            early_emit_threshold: Emit flow early when it reaches this many packets (for demo)
            early_emit_interval: Minimum seconds between early emissions of same flow
        """
        self.flows = defaultdict(lambda: {
            'packets': [],
            'start_time': None,
            'last_update': None,
            'fwd_packets': [],
            'bwd_packets': [],
            'init_fwd_win_bytes': 0,
            'init_bwd_win_bytes': 0,
            'last_early_emit': 0,  # Track when flow was last emitted early
            'early_emit_count': 0  # Number of times emitted early
        })
        self.flow_timeout = flow_timeout
        self.flow_check_interval = flow_check_interval
        self.callback = callback
        self.bidirectional = bidirectional
        self.lock = threading.Lock()
        self.logger = logging.getLogger(__name__)
        self.stats = defaultdict(int)
        
        # Early emission settings for demo mode
        self.early_emit_threshold = early_emit_threshold
        self.early_emit_interval = early_emit_interval
        
        # Start cleanup thread
        self.running = False
        self.cleanup_thread = None
    
    def get_flow_key(self, packet_info):
        """
        Generate 5-tuple flow key from packet info
        
        Args:
            packet_info: Dictionary with packet information
        
        Returns:
            tuple: (src_ip, dst_ip, src_port, dst_port, protocol)
                   or None if invalid
        """
        try:
            src_ip = packet_info.get('src_ip')
            dst_ip = packet_info.get('dst_ip')
            src_port = packet_info.get('src_port', 0)
            dst_port = packet_info.get('dst_port', 0)
            protocol = packet_info.get('protocol', 0)
            
            if not src_ip or not dst_ip:
                return None
            
            # For bidirectional flows, normalize the key
            # (smaller IP/port first to treat both directions as same flow)
            if self.bidirectional:
                if (src_ip, src_port) > (dst_ip, dst_port):
                    return (dst_ip, src_ip, dst_port, src_port, protocol)
            
            return (src_ip, dst_ip, src_port, dst_port, protocol)
        
        except Exception as e:
            self.logger.error(f"Error generating flow key: {e}")
            return None
    
    def get_direction(self, packet_info, flow_key):
        """
        Determine packet direction in flow
        
        Args:
            packet_info: Dictionary with packet information
            flow_key: Flow 5-tuple key
        
        Returns:
            str: 'forward' or 'backward'
        """
        src_ip = packet_info.get('src_ip')
        src_port = packet_info.get('src_port', 0)
        
        # Check if packet is in forward direction
        if src_ip == flow_key[0] and src_port == flow_key[2]:
            return 'forward'
        else:
            return 'backward'
    
    def update_flow(self, packet_info):
        """
        Update flow statistics with new packet
        
        Args:
            packet_info: Dictionary with packet information
            
        Returns:
            tuple: (flow_key, should_emit_early) or (None, False)
        """
        flow_key = self.get_flow_key(packet_info)
        if not flow_key:
            self.stats['invalid_packets'] += 1
            return None, False
        
        current_time = time.time()
        should_emit_early = False
        
        with self.lock:
            flow = self.flows[flow_key]
            
            # Initialize flow on first packet
            if flow['start_time'] is None:
                flow['start_time'] = current_time
                flow['last_early_emit'] = 0
                flow['early_emit_count'] = 0
                self.stats['flows_created'] += 1
                
                # Capture initial TCP window size for forward direction
                if packet_info.get('tcp_window'):
                    flow['init_fwd_win_bytes'] = packet_info['tcp_window']
            
            # Update last seen time
            flow['last_update'] = current_time
            
            # Determine direction
            direction = self.get_direction(packet_info, flow_key)
            packet_info['direction'] = direction
            
            # Add packet to flow
            flow['packets'].append(packet_info)
            
            # Track direction-specific packets
            if direction == 'forward':
                flow['fwd_packets'].append(packet_info)
            else:
                flow['bwd_packets'].append(packet_info)
                
                # Capture initial TCP window for backward direction
                if packet_info.get('tcp_window') and flow['init_bwd_win_bytes'] == 0:
                    flow['init_bwd_win_bytes'] = packet_info['tcp_window']
            
            self.stats['packets_aggregated'] += 1
            
            # Check if we should emit early (for demo mode / attack detection)
            # Emit when: packet count >= threshold AND enough time since last emit
            pkt_count = len(flow['packets'])
            time_since_emit = current_time - flow.get('last_early_emit', 0)
            
            if (pkt_count >= self.early_emit_threshold and 
                time_since_emit >= self.early_emit_interval):
                should_emit_early = True
                flow['last_early_emit'] = current_time
                flow['early_emit_count'] = flow.get('early_emit_count', 0) + 1
                self.stats['early_emissions'] = self.stats.get('early_emissions', 0) + 1
        
        return flow_key, should_emit_early
    
    def get_flow_snapshot(self, flow_key):
        """
        Get a snapshot of a flow's data without removing it.
        Used for early emission / analysis.
        
        Args:
            flow_key: Flow 5-tuple key
            
        Returns:
            dict: Copy of flow data or None
        """
        with self.lock:
            if flow_key in self.flows:
                return dict(self.flows[flow_key])
        return None
    
    def get_flow(self, flow_key):
        """
        Get flow data for a specific key
        
        Args:
            flow_key: Flow 5-tuple key
        
        Returns:
            dict: Flow data or None
        """
        with self.lock:
            return self.flows.get(flow_key)
    
    def get_expired_flows(self):
        """
        Get and remove expired flows
        
        Returns:
            list: List of (flow_key, flow_data) tuples for expired flows
        """
        expired = []
        current_time = time.time()
        
        with self.lock:
            for flow_key in list(self.flows.keys()):
                flow_data = self.flows[flow_key]
                
                if flow_data['last_update'] is None:
                    continue
                
                time_since_update = current_time - flow_data['last_update']
                
                if time_since_update > self.flow_timeout:
                    expired.append((flow_key, dict(flow_data)))
                    del self.flows[flow_key]
                    self.stats['flows_expired'] += 1
        
        return expired
    
    def get_all_flows(self):
        """
        Get all current flows (snapshot)
        
        Returns:
            dict: Dictionary of all active flows
        """
        with self.lock:
            return {k: dict(v) for k, v in self.flows.items()}
    
    def start_cleanup(self):
        """Start background cleanup thread for expired flows"""
        if self.running:
            self.logger.warning("Cleanup thread already running")
            return
        
        self.running = True
        self.cleanup_thread = threading.Thread(target=self._cleanup_loop, daemon=True)
        self.cleanup_thread.start()
        self.logger.info("Flow cleanup thread started")
    
    def _cleanup_loop(self):
        """Background loop to check and expire flows"""
        while self.running:
            try:
                time.sleep(self.flow_check_interval)
                
                expired = self.get_expired_flows()
                
                if expired:
                    self.logger.debug(f"Expired {len(expired)} flows")
                    
                    # Call callback for each expired flow
                    if self.callback:
                        for flow_key, flow_data in expired:
                            try:
                                self.callback(flow_key, flow_data)
                            except Exception as e:
                                self.logger.error(f"Error in flow callback: {e}")
                
                # Log stats periodically
                if self.stats['flows_expired'] % 100 == 0 and self.stats['flows_expired'] > 0:
                    self._log_stats()
                    
            except Exception as e:
                self.logger.error(f"Error in cleanup loop: {e}", exc_info=True)
    
    def stop_cleanup(self):
        """Stop background cleanup thread"""
        if not self.running:
            return
        
        self.logger.info("Stopping flow cleanup thread...")
        self.running = False
        
        if self.cleanup_thread:
            self.cleanup_thread.join(timeout=5)
        
        self._log_stats()
        self.logger.info("Flow cleanup thread stopped")
    
    def _log_stats(self):
        """Log aggregation statistics"""
        with self.lock:
            active_flows = len(self.flows)
        
        self.logger.info(f"Flow stats: {active_flows} active, "
                        f"{self.stats['flows_created']} created, "
                        f"{self.stats['flows_expired']} expired, "
                        f"{self.stats['packets_aggregated']} packets aggregated")
    
    def get_stats(self):
        """
        Get current aggregation statistics
        
        Returns:
            dict: Statistics dictionary
        """
        with self.lock:
            stats = dict(self.stats)
            stats['active_flows'] = len(self.flows)
        return stats
    
    def force_expire_flow(self, flow_key):
        """
        Force a flow to expire immediately
        
        Args:
            flow_key: Flow 5-tuple key
        
        Returns:
            dict: Flow data or None if not found
        """
        with self.lock:
            if flow_key in self.flows:
                flow_data = dict(self.flows[flow_key])
                del self.flows[flow_key]
                self.stats['flows_expired'] += 1
                return flow_data
        return None
    
    def clear_all_flows(self):
        """Clear all flows (useful for testing/reset)"""
        with self.lock:
            count = len(self.flows)
            self.flows.clear()
            self.logger.info(f"Cleared {count} flows")
            return count
