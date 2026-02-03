"""
Packet Sniffer Module
Captures network packets in real-time using scapy
"""
from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
import threading
import queue
import logging
import time
from collections import defaultdict, deque


class PacketSniffer:
    def __init__(self, interface=None, packet_queue=None, filter_str=None, 
                 callback=None, max_queue_size=10000, enqueue_when_callback: bool = False,
                 drop_log_interval_seconds: float = 5.0):
        """
        Initialize packet sniffer
        
        Args:
            interface: Network interface to sniff on (None for default/all)
            packet_queue: Queue to store captured packets
            filter_str: BPF filter string (e.g., "tcp or udp")
            callback: Optional callback function for each packet
            max_queue_size: Maximum size of packet queue
        """
        self.interface = interface
        self.packet_queue = packet_queue or queue.Queue(maxsize=max_queue_size)
        self.filter_str = filter_str or "ip"  # Default: capture all IP packets
        self.callback = callback
        # If a callback is provided, the runtime already processes packets inline.
        # Enqueuing as well creates an unconsumed backlog and will spam "queue full".
        self.enqueue_when_callback = enqueue_when_callback
        self.drop_log_interval_seconds = drop_log_interval_seconds
        self.running = False
        self.sniffer_thread = None
        self.logger = logging.getLogger(__name__)
        self.stats = defaultdict(int)
        self.start_time = None
        
        # Recent packets buffer for dashboard
        self.recent_packets = deque(maxlen=1000)  # Store last 1000 packets
        self.packets_lock = threading.Lock()

        # Drop warning throttling
        self._dropped_since_log = 0
        self._last_drop_log = 0.0
    
    def extract_packet_info(self, packet):
        """
        Extract relevant information from packet
        
        Args:
            packet: Scapy packet object
        
        Returns:
            dict: Extracted packet information
        """
        try:
            packet_info = {
                'timestamp': float(packet.time),
                'size': len(packet),
                'protocol': 0,
                'src_ip': None,
                'dst_ip': None,
                'src_port': 0,
                'dst_port': 0,
                'flags': 0,
                'tcp_window': 0,
                'payload_size': 0
            }
            
            # IP layer
            if packet.haslayer(IP):
                ip_layer = packet[IP]
                packet_info['src_ip'] = ip_layer.src
                packet_info['dst_ip'] = ip_layer.dst
                packet_info['protocol'] = ip_layer.proto
            
            # TCP layer
            if packet.haslayer(TCP):
                tcp_layer = packet[TCP]
                packet_info['src_port'] = tcp_layer.sport
                packet_info['dst_port'] = tcp_layer.dport
                # scapy returns a FlagValue which is not JSON-serializable; store as int.
                try:
                    packet_info['flags'] = int(tcp_layer.flags)
                except Exception:
                    packet_info['flags'] = 0
                packet_info['tcp_window'] = tcp_layer.window
                packet_info['protocol'] = 6  # TCP
                
                # Payload size
                if packet.haslayer(Raw):
                    packet_info['payload_size'] = len(packet[Raw].load)
            
            # UDP layer
            elif packet.haslayer(UDP):
                udp_layer = packet[UDP]
                packet_info['src_port'] = udp_layer.sport
                packet_info['dst_port'] = udp_layer.dport
                packet_info['protocol'] = 17  # UDP
                
                if packet.haslayer(Raw):
                    packet_info['payload_size'] = len(packet[Raw].load)
            
            # ICMP layer
            elif packet.haslayer(ICMP):
                packet_info['protocol'] = 1  # ICMP
            
            return packet_info
            
        except Exception as e:
            self.logger.error(f"Error extracting packet info: {e}")
            return None
    
    def packet_callback(self, packet):
        """
        Process captured packet
        
        Args:
            packet: Scapy packet object
        """
        try:
            # Update statistics
            self.stats['total_packets'] += 1
            
            # Only process IP packets
            if not packet.haslayer(IP):
                self.stats['non_ip_packets'] += 1
                return
            
            # Extract packet information
            packet_info = self.extract_packet_info(packet)
            
            if packet_info is None:
                self.stats['extraction_errors'] += 1
                return
            
            # Store in recent packets buffer for dashboard
            with self.packets_lock:
                self.recent_packets.append(packet_info)
            
            # Call external callback if provided
            if self.callback:
                try:
                    self.callback(packet_info)
                except Exception as e:
                    self.logger.error(f"Error in callback: {e}")

                # Only enqueue if explicitly requested
                if self.enqueue_when_callback:
                    try:
                        self.packet_queue.put_nowait(packet_info)
                        self.stats['queued_packets'] += 1
                    except queue.Full:
                        self.stats['dropped_packets'] += 1
                        self._dropped_since_log += 1
                        now = time.time()
                        if now - self._last_drop_log >= self.drop_log_interval_seconds:
                            self.logger.warning(
                                "Packet queue full; dropped %d packets in last %.1fs",
                                self._dropped_since_log,
                                self.drop_log_interval_seconds,
                            )
                            self._dropped_since_log = 0
                            self._last_drop_log = now
            else:
                # No callback: queue is the primary delivery mechanism
                try:
                    self.packet_queue.put_nowait(packet_info)
                    self.stats['queued_packets'] += 1
                except queue.Full:
                    self.stats['dropped_packets'] += 1
                    self._dropped_since_log += 1
                    now = time.time()
                    if now - self._last_drop_log >= self.drop_log_interval_seconds:
                        self.logger.warning(
                            "Packet queue full; dropped %d packets in last %.1fs",
                            self._dropped_since_log,
                            self.drop_log_interval_seconds,
                        )
                        self._dropped_since_log = 0
                        self._last_drop_log = now
            
            # Log statistics periodically (every 1000 packets)
            if self.stats['total_packets'] % 1000 == 0:
                self._log_stats()
                
        except Exception as e:
            self.logger.error(f"Error in packet callback: {e}", exc_info=True)
    
    def start(self):
        """Start packet capture in background thread"""
        if self.running:
            self.logger.warning("Sniffer already running")
            return
        
        self.running = True
        self.start_time = time.time()
        self.stats.clear()
        
        self.logger.info(f"Starting packet capture on interface: {self.interface or 'ALL INTERFACES'}")
        self.logger.info(f"Using filter: {self.filter_str}")
        self.logger.info("NOTE: Packet capture requires administrator/root privileges")
        
        self.sniffer_thread = threading.Thread(target=self._sniff_packets, daemon=True)
        self.sniffer_thread.start()
        
        # Give sniffer a moment to start
        time.sleep(0.5)
        
        if self.sniffer_thread.is_alive():
            self.logger.info("Packet sniffer started successfully")
        else:
            self.logger.error("Packet sniffer failed to start - check permissions!")
            self.running = False
    
    def _sniff_packets(self):
        """Internal sniffing loop running in background thread"""
        try:
            sniff(
                iface=self.interface,
                prn=self.packet_callback,
                filter=self.filter_str,
                store=False,
                stop_filter=lambda x: not self.running
            )
        except Exception as e:
            self.logger.error(f"Error in sniffing loop: {e}", exc_info=True)
            self.running = False
    
    def stop(self):
        """Stop packet capture"""
        if not self.running:
            self.logger.warning("Sniffer not running")
            return
        
        self.logger.info("Stopping packet sniffer...")
        self.running = False
        
        if self.sniffer_thread:
            self.sniffer_thread.join(timeout=5)
        
        self._log_stats()
        self.logger.info("Packet sniffer stopped")
    
    def _log_stats(self):
        """Log capture statistics"""
        elapsed_time = time.time() - self.start_time if self.start_time else 0
        
        if elapsed_time > 0:
            pps = self.stats['total_packets'] / elapsed_time
            self.logger.info(f"Capture stats: {self.stats['total_packets']} packets "
                           f"({pps:.1f} pps), {self.stats['queued_packets']} queued, "
                           f"{self.stats['dropped_packets']} dropped")
        else:
            self.logger.info(f"Capture stats: {dict(self.stats)}")
    
    def get_stats(self):
        """
        Get current capture statistics
        
        Returns:
            dict: Statistics dictionary
        """
        stats = dict(self.stats)
        total = stats.get('total_packets', 0)
        if self.start_time:
            stats['elapsed_time'] = time.time() - self.start_time
            if stats['elapsed_time'] > 0:
                stats['packets_per_second'] = total / stats['elapsed_time']
            else:
                stats['packets_per_second'] = 0.0
        else:
            stats['elapsed_time'] = 0.0
            stats['packets_per_second'] = 0.0
        return stats
    
    def get_recent_packets(self, limit=100):
        """
        Get recent packets from the buffer
        
        Args:
            limit: Maximum number of packets to return (default: 100)
        
        Returns:
            list: List of recent packet dictionaries
        """
        with self.packets_lock:
            # Return the most recent packets up to the limit
            return list(self.recent_packets)[-limit:]
    
    def is_running(self):
        """Check if sniffer is running"""
        return self.running
    
    def get_packet(self, timeout=None):
        """
        Get next packet from queue
        
        Args:
            timeout: Timeout in seconds (None for blocking)
        
        Returns:
            dict: Packet information or None if timeout
        """
        try:
            return self.packet_queue.get(timeout=timeout)
        except queue.Empty:
            return None

if __name__ == "__main__":
    import argparse
    
    parser = argparse.ArgumentParser(description="Packet Sniffer")
    parser.add_argument("--interface", help="Network interface to sniff on (e.g., 'eth0', 'wlan0')", default=None)
    parser.add_argument("--filter", help="BPF filter string (e.g., 'tcp or udp')", default="ip")
    parser.add_argument("--max-queue-size", help="Maximum size of packet queue", type=int, default=10000)
    
    args = parser.parse_args()
    
    # Configure logging
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s - %(levelname)s - %(message)s",
        handlers=[
            logging.StreamHandler(),
            logging.FileHandler("packet_sniffer.log")
        ]
    )
    
    sniffer = PacketSniffer(
        interface=args.interface,
        filter_str=args.filter,
        max_queue_size=args.max_queue_size
    )
    
    sniffer.start()
    
    try:
        while sniffer.is_running():
            time.sleep(1)
    except KeyboardInterrupt:
        sniffer.stop()
    except Exception as e:
        logging.error(f"Unexpected error: {e}", exc_info=True)
        sniffer.stop()
