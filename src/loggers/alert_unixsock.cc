//--------------------------------------------------------------------------
// Copyright (C) 2014-2025 Cisco and/or its affiliates. All rights reserved.
// Copyright (C) 2002-2013 Sourcefire, Inc.
// Copyright (C) 1998-2002 Martin Roesch <roesch@sourcefire.com>
// Copyright (C) 2000,2001 Andrew R. Baker <andrewb@uab.edu>
//
// This program is free software; you can redistribute it and/or modify it
// under the terms of the GNU General Public License Version 2 as published
// by the Free Software Foundation.  You may not use, modify or distribute
// this program under any other version of the GNU General Public License.
//
// This program is distributed in the hope that it will be useful, but
// WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
// General Public License for more details.
//
// You should have received a copy of the GNU General Public License along
// with this program; if not, write to the Free Software Foundation, Inc.,
// 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.
//--------------------------------------------------------------------------
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include <sys/un.h>
#include <cstring>

#include "events/event.h"
#include "flow/flow.h"
#include "framework/logger.h"
#include "framework/module.h"
#include "log/messages.h"
#include "main/thread.h"
#include "protocols/eth.h"
#include "protocols/ipv4.h"
#include "protocols/ipv6.h"
#include "protocols/packet.h"
#include "protocols/tcp.h"
#include "protocols/udp.h"
#include "utils/util.h"
#include "utils/util_cstring.h"

using namespace snort;

#define UNSOCK_FILE "snort_alert"

/* this is equivalent to the 32-bit pcap pkthdr struct
 */
struct pcap_pkthdr32
{
    uint32_t ts_sec;          /* packet timestamp */
    uint32_t ts_usec;
    uint32_t caplen;          /* packet capture length */
    uint32_t len;             /* packet "real" length */
};

/* this struct is for the alert socket code.... */
// FIXIT-L alert unix sock supports l2-l3-l4 encapsulations

const unsigned int ALERTMSG_LENGTH = 256;
struct Alertpkt
{
    uint8_t alertmsg[ALERTMSG_LENGTH]; /* variable.. */
    struct pcap_pkthdr32 pkth;
    uint32_t dlthdr;       /* datalink header offset. (ethernet, etc.. ) */
    uint32_t nethdr;       /* network header offset. (ip etc...) */
    uint32_t transhdr;     /* transport header offset (tcp/udp/icmp ..) */
    uint32_t data;
    uint32_t val;          /* which fields are valid. (null could be valid also) */
    /* Packet struct --> was null */
#define NOPACKET_STRUCT 0x1
    /* no transport headers in packet */
#define NO_TRANSHDR    0x2
    uint8_t pkt[65535];       // FIXIT-L move to end and send actual size

    uint32_t gid;
    uint32_t sid;
    uint32_t rev;
    uint32_t class_id;
    uint32_t priority;

    uint32_t event_id;
    uint32_t event_ref;

    uint32_t ts_sec;
    uint32_t ts_usec;
};

struct UnixSock
{
    int socket;
    struct sockaddr_un addr;
    Alertpkt alert;
};

static THREAD_LOCAL UnixSock us;

#define s_name "alert_unixsock"

//-------------------------------------------------------------------------
// alert_unixsock module
//-------------------------------------------------------------------------

static const Parameter s_params[] =
{
    // FIXIT-L add name param?

    { nullptr, Parameter::PT_MAX, nullptr, nullptr, nullptr }
};

#define s_help \
    "output event over unix socket"

class UnixSockModule : public Module
{
public:
    UnixSockModule() : Module(s_name, s_help, s_params) { }

    bool set(const char*, Value&, SnortConfig*) override
    { return false; }

    Usage get_usage() const override
    { return GLOBAL; }
};

//-------------------------------------------------------------------------
// Helper function to reconstruct packet headers for rebuilt/data packets
// Returns the total size of the reconstructed packet
//-------------------------------------------------------------------------

static uint32_t reconstruct_packet_with_headers(Packet* p, uint8_t* buffer, uint32_t buffer_size,
    const uint8_t* payload, uint32_t payload_len,
    uint32_t* eth_offset, uint32_t* ip_offset, uint32_t* transport_offset, uint32_t* data_offset)
{
    if (!p || !buffer || !payload)
        return 0;

    uint32_t offset = 0;
    
    // Build Ethernet header (14 bytes)
    if (offset + eth::ETH_HEADER_LEN > buffer_size)
        return 0;
        
    eth::EtherHdr* eth = (eth::EtherHdr*)(buffer + offset);
    memset(eth->ether_dst, 0, 6);
    memset(eth->ether_src, 0, 6);
    *eth_offset = offset;
    offset += eth::ETH_HEADER_LEN;
    
    // Determine IP version from packet or flow
    bool is_ipv4 = true;
    const SfIp* src_ip = nullptr;
    const SfIp* dst_ip = nullptr;
    
    if (p->ptrs.ip_api.is_ip())
    {
        is_ipv4 = p->ptrs.ip_api.is_ip4();
        src_ip = p->ptrs.ip_api.get_src();
        dst_ip = p->ptrs.ip_api.get_dst();
    }
    else if (p->flow)
    {
        // Use flow information
        if (p->is_from_application_client())
        {
            src_ip = &p->flow->client_ip;
            dst_ip = &p->flow->server_ip;
        }
        else
        {
            src_ip = &p->flow->server_ip;
            dst_ip = &p->flow->client_ip;
        }
        is_ipv4 = (src_ip && src_ip->get_family() == AF_INET);
    }
    
    if (!src_ip || !dst_ip)
        return 0;
    
    uint32_t transport_header_len = 0;
    IpProtocol ip_proto = IpProtocol::PROTO_NOT_SET;
    
    // Determine transport protocol
    if (p->type() == PktType::TCP)
    {
        ip_proto = IpProtocol::TCP;
        transport_header_len = tcp::TCP_MIN_HEADER_LEN;
    }
    else if (p->type() == PktType::UDP)
    {
        ip_proto = IpProtocol::UDP;
        transport_header_len = udp::UDP_HEADER_LEN;
    }
    else
    {
        // Default to TCP for PDU/DATA packets (like SMB)
        ip_proto = IpProtocol::TCP;
        transport_header_len = tcp::TCP_MIN_HEADER_LEN;
    }
    
    if (is_ipv4)
    {
        // Build IPv4 header (20 bytes)
        if (offset + ip::IP4_HEADER_LEN > buffer_size)
            return 0;
            
        eth->ether_type = htons(0x0800); // IPv4
        ip::IP4Hdr* iph = (ip::IP4Hdr*)(buffer + offset);
        memset(iph, 0, ip::IP4_HEADER_LEN);
        
        iph->ip_verhl = 0x45; // Version 4, header length 5 (20 bytes)
        iph->ip_tos = 0;
        iph->ip_len = htons(ip::IP4_HEADER_LEN + transport_header_len + payload_len);
        iph->ip_id = 0;
        iph->ip_off = 0;
        iph->ip_ttl = 64;
        iph->ip_proto = ip_proto;
        iph->ip_csum = 0;
        iph->ip_src = *(src_ip->get_ip4_ptr());
        iph->ip_dst = *(dst_ip->get_ip4_ptr());
        
        *ip_offset = offset;
        offset += ip::IP4_HEADER_LEN;
    }
    else
    {
        // IPv6 not fully implemented for simplicity - fallback to IPv4 zero addresses
        // For production, you'd want full IPv6 support
        return 0;
    }
    
    // Build TCP or UDP header
    if (offset + transport_header_len > buffer_size)
        return 0;
        
    *transport_offset = offset;
    
    if (ip_proto == IpProtocol::TCP)
    {
        tcp::TCPHdr* tcph = (tcp::TCPHdr*)(buffer + offset);
        memset(tcph, 0, tcp::TCP_MIN_HEADER_LEN);
        
        tcph->th_sport = htons(p->ptrs.sp);
        tcph->th_dport = htons(p->ptrs.dp);
        tcph->th_seq = 0;
        tcph->th_ack = 0;
        tcph->th_offx2 = 0x50; // Header length 5 (20 bytes), no reserved bits
        tcph->th_flags = TH_ACK | TH_PUSH;
        tcph->th_win = htons(65535);
        tcph->th_sum = 0;
        tcph->th_urp = 0;
        
        offset += tcp::TCP_MIN_HEADER_LEN;
    }
    else if (ip_proto == IpProtocol::UDP)
    {
        udp::UDPHdr* udph = (udp::UDPHdr*)(buffer + offset);
        memset(udph, 0, udp::UDP_HEADER_LEN);
        
        udph->uh_sport = htons(p->ptrs.sp);
        udph->uh_dport = htons(p->ptrs.dp);
        udph->uh_len = htons(udp::UDP_HEADER_LEN + payload_len);
        udph->uh_chk = 0;
        
        offset += udp::UDP_HEADER_LEN;
    }
    
    // Copy payload data
    *data_offset = offset;
    if (offset + payload_len > buffer_size)
        payload_len = buffer_size - offset; // Truncate if needed
        
    memcpy(buffer + offset, payload, payload_len);
    offset += payload_len;
    
    return offset;
}

//-------------------------------------------------------------------------

static void get_alert_pkt(
    Packet* p, const char* msg, const Event& event)
{
    // FIXIT-L minimize or eliminate memset
    memset((char*)&us.alert,0,sizeof(us.alert));

    event.get_sig_ids(us.alert.gid, us.alert.sid, us.alert.rev);

    us.alert.class_id = event.get_class_id();
    us.alert.priority = event.get_priority();

    us.alert.event_id = event.get_event_id();
    us.alert.event_ref = event.get_event_reference();

    event.get_timestamp(us.alert.ts_sec, us.alert.ts_usec);

    if (p && (p->pkt || p->is_data()))
    {
        us.alert.pkth.ts_sec = (uint32_t)p->pkth->ts.tv_sec;
        us.alert.pkth.ts_usec = (uint32_t)p->pkth->ts.tv_usec;
        
        // For rebuilt/data packets, reconstruct headers so the receiver can parse them
        if (p->is_data() || p->is_rebuilt())
        {
            uint32_t eth_off = 0, ip_off = 0, trans_off = 0, data_off = 0;
            
            uint32_t total_len = reconstruct_packet_with_headers(
                p, us.alert.pkt, sizeof(us.alert.pkt),
                p->data, p->dsize,
                &eth_off, &ip_off, &trans_off, &data_off);
            
            if (total_len > 0)
            {
                us.alert.pkth.caplen = total_len;
                us.alert.pkth.len = total_len;
                us.alert.dlthdr = eth_off;
                us.alert.nethdr = ip_off;
                us.alert.transhdr = trans_off;
                us.alert.data = data_off;
                // Don't set NO_TRANSHDR since we reconstructed headers
            }
            else
            {
                // Reconstruction failed, just send payload data
                us.alert.pkth.caplen = p->dsize;
                us.alert.pkth.len = p->dsize;
                memmove(us.alert.pkt, (const void*)p->data, p->dsize);
                us.alert.data = 0;
                us.alert.val |= NO_TRANSHDR;
            }
        }
        else
        {
            // Wire packet - use as-is
            us.alert.pkth.caplen = p->pktlen;
            us.alert.pkth.len = p->pkth->pktlen;
            memmove(us.alert.pkt, (const void*)p->pkt, us.alert.pkth.caplen);
        }
    }
    else
        us.alert.val |= NOPACKET_STRUCT;

    if (msg)
    {
        // FIXIT-L avoid memmove?
        memmove( (void*)us.alert.alertmsg, (const void*)msg,
            strlen(msg)>ALERTMSG_LENGTH-1 ? ALERTMSG_LENGTH - 1 : strlen(msg));
    }

    /* some data which will help monitoring utility to dissect packet */
    /* For wire packets, calculate header offsets. For rebuilt packets, 
     * offsets are already set by reconstruct_packet_with_headers() */
    if (!(us.alert.val & NOPACKET_STRUCT) && p && p->pkt && !p->is_data() && !p->is_rebuilt())
    {
        if (p->proto_bits & PROTO_BIT__ETH)
        {
            const eth::EtherHdr* eh = layer::get_eth_layer(p);
            us.alert.dlthdr=(const char*)eh-(const char*)p->pkt;
        }

        /* we don't log any headers besides eth yet */
        if (p->ptrs.ip_api.is_ip())
        {
            if (p->ptrs.ip_api.is_ip4())
                us.alert.nethdr=(const char*)p->ptrs.ip_api.get_ip4h()-(const char*)p->pkt;
            else
                us.alert.nethdr=(const char*)p->ptrs.ip_api.get_ip6h()-(const char*)p->pkt;

            switch (p->type())
            {
            case PktType::TCP:
                if (p->ptrs.tcph)
                    us.alert.transhdr=(const char*)p->ptrs.tcph-(const char*)p->pkt;
                break;

            case PktType::UDP:
                if (p->ptrs.udph)
                    us.alert.transhdr=(const char*)p->ptrs.udph-(const char*)p->pkt;
                break;

            case PktType::ICMP:
                if (p->ptrs.icmph)
                    us.alert.transhdr=(const char*)p->ptrs.icmph-(const char*)p->pkt;
                break;

            default:
                /* us.alert.transhdr is null due to initial memset */
                us.alert.val|=NO_TRANSHDR;
                break;
            } /* switch */
        }

        if (p->data)
            us.alert.data=p->data - p->pkt;
    }
}

//-------------------------------------------------------------------------

static void OpenAlertSock()
{
    std::string name;
    get_instance_file(name, UNSOCK_FILE);

    if ( access(name.c_str(), W_OK) )
        ErrorMessage("%s file doesn't exist or isn't writable\n", name.c_str());

    memset((char*)&us.addr, 0, sizeof(us.addr));
    us.addr.sun_family = AF_UNIX;

    /* copy path over and preserve a null byte at the end */
    SnortStrncpy(us.addr.sun_path, name.c_str(), sizeof(us.addr.sun_path));

    if ( (us.socket = socket(AF_UNIX, SOCK_DGRAM, 0)) < 0 )
        FatalError("socket() call failed: %s", get_error(errno));

#ifdef __FreeBSD__
    int buflen=sizeof(us.alert);

    if ( setsockopt(us.socket, SOL_SOCKET, SO_SNDBUF, (char*)&buflen, sizeof(int)) < 0 )
        FatalError("setsockopt() call failed: %s", get_error(errno));
#endif
}

//-------------------------------------------------------------------------

class UnixSockLogger : public Logger
{
public:
    UnixSockLogger() = default;

    void open() override;
    void close() override;

    void alert(Packet*, const char* msg, const Event&) override;
};

void UnixSockLogger::open()
{
    OpenAlertSock();
}

void UnixSockLogger::close()
{
    if ( us.socket >= 0 )
        ::close(us.socket);

    us.socket = -1;
}

void UnixSockLogger::alert(Packet* p, const char* msg, const Event& event)
{
    get_alert_pkt(p, msg, event);

    if (sendto(us.socket,(const void*)&us.alert,sizeof(us.alert),
        0,(struct sockaddr*)&us.addr,sizeof(us.addr))==-1)
    {
        /* whatever we do to sign that some alerts could be missed */
    }
}

//-------------------------------------------------------------------------

static Module* mod_ctor()
{ return new UnixSockModule; }

static void mod_dtor(Module* m)
{ delete m; }

static Logger* unix_sock_ctor(Module*)
{ return new UnixSockLogger; }

static void unix_sock_dtor(Logger* p)
{ delete p; }

static LogApi unix_sock_api
{
    {
        PT_LOGGER,
        sizeof(LogApi),
        LOGAPI_VERSION,
        0,
        API_RESERVED,
        API_OPTIONS,
        s_name,
        s_help,
        mod_ctor,
        mod_dtor
    },
    OUTPUT_TYPE_FLAG__ALERT,
    unix_sock_ctor,
    unix_sock_dtor
};

#ifdef BUILDING_SO
SO_PUBLIC const BaseApi* snort_plugins[] =
#else
const BaseApi* alert_unixsock[] =
#endif
{
    &unix_sock_api.base,
    nullptr
};

