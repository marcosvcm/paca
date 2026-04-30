/* does vegas , probe baseRTT, repeat. with ewma. with pacing*/
// VPROBE 2
// Flamingo

#include <linux/mm.h>
#include <linux/module.h>
#include <linux/skbuff.h>
#include <linux/inet_diag.h>
#include <net/tcp.h>


#define MinCWND 2U
#define ProbeRoundMult 2U // 
#define VegasRoundMult 16U // 


static int alpha = 2;
static int beta  = 4;
static int gamma = 1;
module_param(alpha, int, 0644);
MODULE_PARM_DESC(alpha, "lower bound of packets in network");
module_param(beta, int, 0644);
MODULE_PARM_DESC(beta, "upper bound of packets in network");
module_param(gamma, int, 0644);
MODULE_PARM_DESC(gamma, "limit on increase (scale by 2)");

enum flamingo_phase {
	FLAMINGO_PHASE_VEGAS = 0,
	FLAMINGO_PHASE_PROBE = 1
};

struct flamingo {
	u32 beg_snd_nxt;
	u16 cntRTT;
	u32 minRTT;
	u32 baseRTT;
	u32 tempBaseRTT; // temporary baseRTT
	u32 steadyCwnd;
	u32 stMarker;
	u32 rMarker;
	u8 phase;
	u8 doing_flamingo_now;
	u32 rttNow; // current RTT
	u32 roundCntr; // counter for the #CWNDs
	u32 roundCntrTime; // counter for the #(CWND time)
};

static void flamingo_enable(struct sock *sk)
{
	const struct tcp_sock *tp = tcp_sk(sk);
	struct flamingo *flamingo = inet_csk_ca(sk);

	flamingo->doing_flamingo_now = 1;
	flamingo->phase = FLAMINGO_PHASE_VEGAS;
	flamingo->stMarker = tcp_jiffies32;
	flamingo->rMarker = 0;
	flamingo->beg_snd_nxt = tp->snd_nxt;
	flamingo->cntRTT = 0;
	flamingo->minRTT = 0x7fffffff;
	flamingo->roundCntr = 0;
	flamingo->roundCntrTime = 0;
}

static inline void flamingo_disable(struct sock *sk)
{
	struct flamingo *flamingo = inet_csk_ca(sk);

	flamingo->doing_flamingo_now = 0;
	flamingo->phase = FLAMINGO_PHASE_VEGAS;
	flamingo->stMarker = tcp_jiffies32;
	flamingo->rMarker = 0;
}

// Converts the cwnd to a pacing rate
static void flamingoPaceSet(struct sock *sk, u32 cwnd){
	struct tcp_sock *tp = tcp_sk(sk);
	u64 rate; // bytes per second
	u32 rtt_us;

	/* If RTT is unknown, don’t set pacing */
	if (tp->srtt_us == 0)
		return;

	/* Use smoothed RTT in microseconds (srtt_us >> 3 = ~srtt) */
	rtt_us = max(tp->srtt_us >> 3, 1U);

	/* Pacing rate = cwnd * MSS / RTT
	 * RTT is in usec, so scale to seconds. */
	rate = (u64)cwnd * tp->mss_cache * USEC_PER_SEC;
	do_div(rate, rtt_us);

	WRITE_ONCE(sk->sk_pacing_rate, rate);
}

static void tcp_flamingo_init(struct sock *sk)
{
	struct flamingo *flamingo = inet_csk_ca(sk);
	flamingo->steadyCwnd = 0;
	flamingo->baseRTT = 0x7fffffff;
	flamingo->tempBaseRTT = 0;
	flamingo_enable(sk);
}

static void tcp_flamingo_pkts_acked(struct sock *sk, const struct ack_sample *sample)
{
	struct flamingo *flamingo = inet_csk_ca(sk);
	u32 vrtt;
	if (sample->rtt_us < 0)
		return;

	vrtt = sample->rtt_us + 1;
	if (vrtt < flamingo->baseRTT)
		flamingo->baseRTT = vrtt;

	flamingo->minRTT = min(flamingo->minRTT, vrtt);
	flamingo->cntRTT++;
	
	if (flamingo->phase == FLAMINGO_PHASE_PROBE) { // 
		if (flamingo->tempBaseRTT == 0)
			flamingo->tempBaseRTT = vrtt;
		else
			flamingo->tempBaseRTT = (3 * flamingo->tempBaseRTT + vrtt) / 4;
	}
}

static void tcp_flamingo_state(struct sock *sk, u8 ca_state)
{
	if (ca_state == TCP_CA_Open)
		flamingo_enable(sk);
	else
		flamingo_disable(sk);
}

static void tcp_flamingo_cwnd_event(struct sock *sk, enum tcp_ca_event event)
{
	if (event == CA_EVENT_CWND_RESTART || event == CA_EVENT_TX_START)
		tcp_flamingo_init(sk);
}

static inline u32 tcp_flamingo_ssthresh(struct tcp_sock *tp)
{
	return min(tp->snd_ssthresh, tcp_snd_cwnd(tp));
}

static u32 tcp_newvegas_ssthresh(struct sock *sk)
{
	struct tcp_sock *tp = tcp_sk(sk);
	return tcp_snd_cwnd(tp);
}

static void tcp_flamingo_cong_avoid(struct sock *sk, u32 ack, u32 acked)
{
	struct tcp_sock *tp = tcp_sk(sk);
	struct flamingo *flamingo = inet_csk_ca(sk);

	if (!flamingo->doing_flamingo_now) {
		tcp_reno_cong_avoid(sk, ack, acked);
		return;
	}

	if (after(ack, flamingo->beg_snd_nxt)) {
		flamingo->beg_snd_nxt = tp->snd_nxt;

		if (flamingo->cntRTT <= 2) {
			tcp_reno_cong_avoid(sk, ack, acked);
		} else {
			u32 rtt = flamingo->minRTT;
			u64 target_cwnd = (u64)tcp_snd_cwnd(tp) * flamingo->baseRTT;
			do_div(target_cwnd, rtt);
			u32 diff;
			if (rtt > flamingo->baseRTT)
				diff = tcp_snd_cwnd(tp) * (rtt - flamingo->baseRTT) / flamingo->baseRTT;
			else
				diff = 0;

			if (diff > gamma && tcp_in_slow_start(tp)) {
				u32 vcwnd = min(tcp_snd_cwnd(tp), (u32)target_cwnd + 1);
				flamingoPaceSet(sk, vcwnd);
				tcp_snd_cwnd_set(tp, vcwnd);
				tp->snd_ssthresh = tcp_flamingo_ssthresh(tp);
			} else if (tcp_in_slow_start(tp)) {
				tcp_slow_start(tp, acked);
			} else {

				flamingo->roundCntr++;

				if (flamingo->phase == FLAMINGO_PHASE_VEGAS) {
					if (diff > beta) {
						u32 ncwnd = tcp_snd_cwnd(tp) - 1;
						flamingoPaceSet(sk, ncwnd);
						tcp_snd_cwnd_set(tp, ncwnd);
						tp->snd_ssthresh = tcp_flamingo_ssthresh(tp);
					} else if (diff < alpha) {
						u32 ncwnd = tcp_snd_cwnd(tp) + 1;
						flamingoPaceSet(sk, ncwnd);
						tcp_snd_cwnd_set(tp, ncwnd);
					}

					if (flamingo->steadyCwnd == 0)
						flamingo->steadyCwnd = tcp_snd_cwnd(tp);
					else
						flamingo->steadyCwnd = (7 * flamingo->steadyCwnd + tcp_snd_cwnd(tp)) >> 3;

					if (flamingo->roundCntr >= VegasRoundMult) {
						flamingo->phase = FLAMINGO_PHASE_PROBE;
						flamingo->roundCntr = 0;
						flamingo->tempBaseRTT = 0;
						flamingoPaceSet(sk, flamingo->steadyCwnd-1);
						tcp_snd_cwnd_set(tp, flamingo->steadyCwnd);
					}
				} else if (flamingo->phase == FLAMINGO_PHASE_PROBE) {
					if (flamingo->roundCntr >= ProbeRoundMult) {
						flamingo->phase = FLAMINGO_PHASE_VEGAS;
						flamingo->roundCntr = 0;
						flamingo->baseRTT = (3* flamingo->baseRTT + 5* flamingo->tempBaseRTT) >> 3;
					}
				}
			}

			if (tcp_snd_cwnd(tp) < 2) {
				tcp_snd_cwnd_set(tp, 2);
			} else if (tcp_snd_cwnd(tp) > tp->snd_cwnd_clamp) {
				tcp_snd_cwnd_set(tp, tp->snd_cwnd_clamp);
				flamingoPaceSet(sk, (tp->snd_cwnd_clamp * 7) / 8);
			}

			tp->snd_ssthresh = tcp_current_ssthresh(sk);
		}
		flamingo->cntRTT = 0;
		flamingo->minRTT = 0x7fffffff;
	} else if (tcp_in_slow_start(tp)) {
		tcp_slow_start(tp, acked);
	}
}

static struct tcp_congestion_ops tcp_flamingo __read_mostly = {
	.init		= tcp_flamingo_init,
	.ssthresh	= tcp_newvegas_ssthresh,
	.undo_cwnd	= tcp_reno_undo_cwnd,
	.cong_avoid	= tcp_flamingo_cong_avoid,
	.pkts_acked	= tcp_flamingo_pkts_acked,
	.set_state	= tcp_flamingo_state,
	.cwnd_event	= tcp_flamingo_cwnd_event,
	.owner		= THIS_MODULE,
	.name		= "flamingo",
};

static int __init tcp_flamingo_register(void)
{
	BUILD_BUG_ON(sizeof(struct flamingo) > ICSK_CA_PRIV_SIZE);
	tcp_register_congestion_control(&tcp_flamingo);
	return 0;
}

static void __exit tcp_flamingo_unregister(void)
{
	tcp_unregister_congestion_control(&tcp_flamingo);
}

module_init(tcp_flamingo_register);
module_exit(tcp_flamingo_unregister);

MODULE_AUTHOR("M&M");
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("TCP Flamingo");




