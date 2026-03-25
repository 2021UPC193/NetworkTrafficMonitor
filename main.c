#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_cycles.h>
#include <rte_lcore.h>
#include <rte_mbuf.h>
#include <signal.h>
#include <rte_ip.h>
#include <rte_malloc.h>
#include <rte_net.h>

#define RX_RING_SIZE 1024
#define TX_RING_SIZE 1024

#define NUM_MBUFS 8191
#define MBUF_CACHE_SIZE 250
#define BURST_SIZE 32

struct stats {
    uint64_t total_pkts;      /* 总包数 */
    uint64_t total_bytes;     /* 总字节数 */
	uint64_t arp_pkts;	   	  /* ARP包数 */
	uint64_t pppoe_pkts;	  /* PPPoE包数 */
    uint64_t tcp_pkts;        /* TCP包数 */
    uint64_t udp_pkts;        /* UDP包数 */
    uint64_t icmp_pkts;       /* ICMP包数 */
    uint64_t other_pkts;      /* 其他协议包数 */
};

static volatile int force_quit = 0;

static void signal_handler(int signum) {
    if (signum == SIGINT || signum == SIGTERM) {
        force_quit = 1;
    }
}

static inline int
port_init(uint16_t port, struct rte_mempool *mbuf_pool)
{
	struct rte_eth_conf port_conf;
	const uint16_t rx_rings = 1, tx_rings = 1;
	uint16_t nb_rxd = RX_RING_SIZE;
	uint16_t nb_txd = TX_RING_SIZE;
	int retval;
	struct rte_eth_dev_info dev_info;
	struct rte_eth_txconf txconf;

	if (!rte_eth_dev_is_valid_port(port))
		return -1;

	memset(&port_conf, 0, sizeof(struct rte_eth_conf));

	retval = rte_eth_dev_info_get(port, &dev_info);
	if (retval != 0) {
		printf("Error during getting device (port %u) info: %s\n", port, strerror(-retval));
		return retval;
	}

	if (dev_info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE)
		port_conf.txmode.offloads |= RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE;

	/* Configure the Ethernet device. */
	retval = rte_eth_dev_configure(port, rx_rings, tx_rings, &port_conf);
	if (retval != 0)
		return retval;

	retval = rte_eth_dev_adjust_nb_rx_tx_desc(port, &nb_rxd, &nb_txd);
	if (retval != 0)
		return retval;

	/* 为port分配一个接收队列. */
	retval = rte_eth_rx_queue_setup(port, 0, nb_rxd, rte_eth_dev_socket_id(port), NULL, mbuf_pool);
	if (retval < 0)
		return retval;
	
	txconf = dev_info.default_txconf;
	txconf.offloads = port_conf.txmode.offloads;

	/* 为port分配一个发送队列. */
	retval = rte_eth_tx_queue_setup(port, 0, nb_txd, rte_eth_dev_socket_id(port), &txconf);
	if (retval < 0)
		return retval;

	/* 启动port. 8< */
	retval = rte_eth_dev_start(port);
	if (retval < 0)
		return retval;

	/* 显示端口的MAC地址. */
	struct rte_ether_addr addr;
	retval = rte_eth_macaddr_get(port, &addr);
	if (retval != 0)
		return retval;
	printf("Port %u MAC: %02" PRIx8 " %02" PRIx8 " %02" PRIx8
			   " %02" PRIx8 " %02" PRIx8 " %02" PRIx8 "\n",
			port, RTE_ETHER_ADDR_BYTES(&addr));

	/* 在混杂模式下启用以太网设备的接收功能 */
	retval = rte_eth_promiscuous_enable(port);
	if (retval != 0)
		return retval;

	return 0;
}
/* >8 End of main functional part of port initialization. */

/* 解析数据包协议类型 */
static void parse_packet(struct rte_mbuf *buf, struct stats *stat) {
    struct rte_ether_hdr *eth_hdr;
    uint16_t ether_type;

    eth_hdr = rte_pktmbuf_mtod(buf, struct rte_ether_hdr *);
    ether_type = rte_be_to_cpu_16(eth_hdr->ether_type);


    if (ether_type == RTE_ETHER_TYPE_IPV4) {
		struct rte_ipv4_hdr *ipv4_hdr;
        ipv4_hdr = rte_pktmbuf_mtod_offset(buf, struct rte_ipv4_hdr *,
                                            sizeof(struct rte_ether_hdr));
        /* 检查包长是否足够 */
		uint8_t ip_hdr_len = (ipv4_hdr->version_ihl & 0x0F) * 4;
		if (rte_pktmbuf_data_len(buf) < sizeof(struct rte_ether_hdr) + ip_hdr_len) {
			stat->other_pkts++;
			return;
		}

        switch (ipv4_hdr->next_proto_id) {
            case IPPROTO_TCP:
                stat->tcp_pkts++;
                break;
            case IPPROTO_UDP:
                stat->udp_pkts++;
                break;
            case IPPROTO_ICMP:
                stat->icmp_pkts++;
                break;
            default:
                stat->other_pkts++;
                break;
        }
    } else if(ether_type == RTE_ETHER_TYPE_IPV6) {
        struct rte_ipv6_hdr *ipv6_hdr;

        ipv6_hdr = rte_pktmbuf_mtod_offset(buf, struct rte_ipv6_hdr *,
                                            sizeof(struct rte_ether_hdr));
        /* 检查IPv6头长度 */
        if (rte_pktmbuf_data_len(buf) < sizeof(struct rte_ether_hdr) +
            sizeof(struct rte_ipv6_hdr)) {
            stat->other_pkts++;
            return;
        }

		int next_proto;
		uint32_t offset = sizeof(struct rte_ether_hdr);
		int is_frag = 0;
        /* rte_ipv6_skip_exthdr 会跳过扩展头，返回下一个协议号 */
		next_proto = rte_net_skip_ip6_ext(ipv6_hdr->proto, buf, &offset, &is_frag);
		if (next_proto < 0) {
			stat->other_pkts++;
			return;
		}

        switch (next_proto) {
            case IPPROTO_TCP:
                stat->tcp_pkts++;
                break;
            case IPPROTO_UDP:
                stat->udp_pkts++;
                break;
            case IPPROTO_ICMPV6:
                stat->icmp_pkts++;
                break;
            default:
                stat->other_pkts++;
                break;
        }
    } else if(ether_type == RTE_ETHER_TYPE_ARP) {
		stat->arp_pkts++;
	} else if(ether_type == RTE_ETHER_TYPE_PPPOE_DISCOVERY ||
		 ether_type == RTE_ETHER_TYPE_PPPOE_SESSION) {
		stat->pppoe_pkts++;
	} else {
		stat->other_pkts++;
	}
}

/*
 * “lcore 主线程”。这是执行工作的主要线程，它从输入端口读取数据，并将数据写入输出端口。
 * 基本转发应用线程核心 */
static void
lcore_main(void)
{
	uint16_t port = 0;
	uint64_t prev_tsc = rte_get_timer_cycles();
	uint64_t cur_tsc;
    uint64_t hz = rte_get_timer_hz();
    uint64_t interval_tsc = hz;  /* 1秒的时钟周期数 */
	struct stats *stats;

	stats = rte_zmalloc(NULL, sizeof(struct stats), 0);
	if (stats == NULL) {
		rte_exit(EXIT_FAILURE, "Failed to allocate stats memory\n");
	}
	memset(stats, 0, sizeof(*stats));

	printf("\nCore %u forwarding packets. [Ctrl+C to quit]\n",
			rte_lcore_id());

	while (!force_quit) {
		/* 从一对端口中的第一个端口获取一波接收数据包 */
		struct rte_mbuf *bufs[BURST_SIZE];
		const uint16_t nb_rx = rte_eth_rx_burst(port, 0, bufs, BURST_SIZE);

		if (nb_rx > 0){
			for (int i = 0; i < nb_rx; i++) {
				struct rte_mbuf *buf = bufs[i];
				stats->total_pkts++;
				stats->total_bytes += buf->pkt_len;
				parse_packet(buf, stats);
				rte_pktmbuf_free(buf);
			}
		}

		/* 检查是否到达一秒 */
        cur_tsc = rte_get_timer_cycles();
        if (cur_tsc - prev_tsc >= interval_tsc) {
            double elapsed = (double)(cur_tsc - prev_tsc) / hz;
            double pps = stats->total_pkts / elapsed;
            double bps = stats->total_bytes * 8 / elapsed;  /* 转换为bps */

            /* 打印统计信息 */
            rte_log(RTE_LOG_INFO, RTE_LOGTYPE_USER1,
			"\n+----------------------+-------------------------------+\n"
			"| Traffic Statistics (1 second)                         |\n"
			"+----------------------+-------------------------------+\n"
			"| PPS       : %10.2f | Bandwidth : %14.2f bps      |\n"
			"+----------------------+-------------------------------+\n"
			"| TCP       : %10"PRIu64" | UDP       : %10"PRIu64" |\n"
			"| ICMP      : %10"PRIu64" | ARP       : %10"PRIu64" |\n"
			"| PPPoE     : %10"PRIu64" | Other     : %10"PRIu64" |\n"
			"+----------------------+-------------------------------+\n",
			pps, bps,
			stats->tcp_pkts, stats->udp_pkts,
			stats->icmp_pkts, stats->arp_pkts,
			stats->pppoe_pkts, stats->other_pkts);

            memset(stats, 0, sizeof(*stats));
            prev_tsc = cur_tsc;
        }
	}

	rte_free(stats);
}

/*
 * The main function, which does initialization and calls the per-lcore
 * functions.
 */
int
main(int argc, char *argv[])
{
	struct rte_mempool *mbuf_pool;
	unsigned nb_ports;
	uint16_t portid = 0;

	/* 初始化EAL 8< */
	int ret = rte_eal_init(argc, argv);
	if (ret < 0)
		rte_exit(EXIT_FAILURE, "Error with EAL initialization\n");
	/* >8 结束初始化 */

	signal(SIGINT, signal_handler);
	signal(SIGTERM, signal_handler);

	argc -= ret;
	argv += ret;

	nb_ports = rte_eth_dev_count_avail();
	if (nb_ports < 1)
		rte_exit(EXIT_FAILURE, "Error: no enough ports available\n");

	mbuf_pool = rte_pktmbuf_pool_create("MBUF_POOL", NUM_MBUFS,
		MBUF_CACHE_SIZE, 0, RTE_MBUF_DEFAULT_BUF_SIZE, rte_socket_id());

	if (mbuf_pool == NULL)
		rte_exit(EXIT_FAILURE, "Cannot create mbuf pool\n");

	if (port_init(portid, mbuf_pool) != 0)
		rte_exit(EXIT_FAILURE, "Cannot init port %"PRIu16 "\n", portid);


	if (rte_lcore_count() > 1)
		printf("\nWARNING: Too many lcores enabled. Only 1 used.\n");

	/* Call lcore_main on the main core only. Called on single lcore. 8< */
	lcore_main();
	/* >8 End of called on single lcore. */

	/* 清除 EAL 环境 */
	rte_eth_dev_stop(portid);
    rte_eth_dev_close(portid);
	rte_eal_cleanup();

	return 0;
}