/* does vegas with ewma baseRTT. with pacing*/
// VMEAN 2
// Sunset

#include <linux/mm.h>
#include <linux/module.h>
#include <linux/skbuff.h>
#include <linux/inet_diag.h>
#include <net/tcp.h>


#define MinCWND 2U


static int alpha = 2;
static int beta  = 4;
static int gamma = 1;
module_param(alpha, int, 0644);
MODULE_PARM_DESC(alpha, "lower bound of packets in network");
module_param(beta, int, 0644);
MODULE_PARM_DESC(beta, "upper bound of packets in network");
module_param(gamma, int, 0644);
MODULE_PARM_DESC(gamma, "limit on increase (scale by 2)");

struct sunset {
	u32	beg_snd_nxt; /* right edge during last RTT */
	u32	beg_snd_una; /* left edge  during last RTT */
	u32	beg_snd_cwnd; /* saves the size of the cwnd */
	u8	doing_sunset_now; /* if true, do sunset for this RTT */
	u16	cntRTT; /* # of RTTs measured within last RTT */
	u32	minRTT; /* min of RTTs measured within last RTT (in usec) */
	u32	baseRTT; /* the min of all sunset RTT measurements seen (in usec) */
	u32 steadyCwnd; // the steady cwnd
};


static void sunset_enable(struct sock *sk)
{
	const struct tcp_sock *tp = tcp_sk(sk);
	struct sunset *sunset = inet_csk_ca(sk);
	/* Begin taking sunset samples next time we send something. */
	sunset->doing_sunset_now = 1;
	/* Set the beginning of the next send window. */
	sunset->beg_snd_nxt = tp->snd_nxt;
	sunset->cntRTT = 0;
	sunset->minRTT = 0x7fffffff;
}

static inline void sunset_disable(struct sock *sk)
{
	struct sunset *sunset = inet_csk_ca(sk);
	sunset->doing_sunset_now = 0;
}

static void tcp_sunset_init(struct sock *sk)
{
	struct sunset *sunset = inet_csk_ca(sk);

	sunset->steadyCwnd = MinCWND;
	sunset->baseRTT = 0x7fffffff;
	sunset_enable(sk);
}

static void tcp_sunset_pkts_acked(struct sock *sk, const struct ack_sample *sample)
{
	struct sunset *sunset = inet_csk_ca(sk);
	u32 vrtt;

	if (sample->rtt_us < 0)
		return;

	/* Never allow zero rtt or baseRTT */
	vrtt = sample->rtt_us + 1;

	/* Filter to find propagation delay: */
	if (vrtt < sunset->baseRTT)
		sunset->baseRTT = vrtt;

	/* Find the min RTT during the last RTT to find
	 * the current prop. delay + queuing delay:*/
	sunset->minRTT = min(sunset->minRTT, vrtt);
	sunset->cntRTT++;
}

static void tcp_sunset_state(struct sock *sk, u8 ca_state)
{
	if (ca_state == TCP_CA_Open)
		sunset_enable(sk);
	else
		sunset_disable(sk);
}

static void tcp_sunset_cwnd_event(struct sock *sk, enum tcp_ca_event event)
{
	if (event == CA_EVENT_CWND_RESTART || event == CA_EVENT_TX_START)
		tcp_sunset_init(sk);

}

static inline u32 tcp_sunset_ssthresh(struct tcp_sock *tp)
{
	return  min(tp->snd_ssthresh, tcp_snd_cwnd(tp));
}

static u32 tcp_newvegas_ssthresh(struct sock *sk)
{
	struct tcp_sock *tp = tcp_sk(sk);
	return tcp_snd_cwnd(tp);
}

static void tcp_sunset_cong_avoid(struct sock *sk, u32 ack, u32 acked)
{
	struct tcp_sock *tp = tcp_sk(sk);
	struct sunset *sunset = inet_csk_ca(sk);

	if (!sunset->doing_sunset_now) {
		tcp_reno_cong_avoid(sk, ack, acked);
		return;
	}

	if (after(ack, sunset->beg_snd_nxt)) {
		sunset->beg_snd_nxt  = tp->snd_nxt;

		if (sunset->cntRTT <= 2) {
			/* We don't have enough RTT samples to do the sunset
			 * calculation, so we'll behave like Reno.*/
			tcp_reno_cong_avoid(sk, ack, acked);			
		} else {
			u32 rtt;
			int diff;
			u64 target_cwnd;

			rtt = sunset->minRTT;

			sunset->baseRTT = (15 * sunset->baseRTT + sunset->minRTT) / 16;

			target_cwnd = (u64)tcp_snd_cwnd(tp) * sunset->baseRTT;
			do_div(target_cwnd, rtt);

			diff = tcp_snd_cwnd(tp) * (rtt-sunset->baseRTT) / sunset->baseRTT;

			if (diff > gamma && tcp_in_slow_start(tp)) {
				/* Going too fast. Time to slow down
				 * and switch to congestion avoidance.*/
				u32 vcwnd = (min(tcp_snd_cwnd(tp), (u32)target_cwnd + 1));
				//tcp_snd_cwnd_set(tp, (vcwnd*6 + sunset->aCwnd*2)/8);
				//tcp_snd_cwnd_set(tp, min((vcwnd*6 + sunset->aCwnd*2)/8, 2*vcwnd));
				tcp_snd_cwnd_set(tp, vcwnd);
				tp->snd_ssthresh = tcp_sunset_ssthresh(tp);

			} else if (tcp_in_slow_start(tp)) {
				/* Slow start.  */
				tcp_slow_start(tp, acked);
			} else {
				/* Congestion avoidance. */
				/* Figure out where we would like cwnd to be.*/
				if (diff > beta) {
					/* The old window was too fast, so we slow down.*/
					u32 vcwnd = (tcp_snd_cwnd(tp) - 1);
					tcp_snd_cwnd_set(tp, vcwnd);
					//tcp_snd_cwnd_set(tp, min((vcwnd*6 + sunset->aCwnd*2)/8, 2*vcwnd));
					tp->snd_ssthresh = tcp_sunset_ssthresh(tp);
				} else if (diff < alpha) {
					/* We don't have enough extra packets
					 * in the network, so speed up.*/
					u32 vcwnd = (tcp_snd_cwnd(tp) + 1);
					tcp_snd_cwnd_set(tp, vcwnd);
				} else {
					/* Sending just as fast as we should be.*/
				}
			}

			if (tcp_snd_cwnd(tp) < 2)
				tcp_snd_cwnd_set(tp, 2);
			else if (tcp_snd_cwnd(tp) > tp->snd_cwnd_clamp)
				tcp_snd_cwnd_set(tp, tp->snd_cwnd_clamp);

			tp->snd_ssthresh = tcp_current_ssthresh(sk);
		}

		/* Wipe the slate clean for the next RTT. */
		sunset->cntRTT = 0;
		sunset->minRTT = 0x7fffffff;
	} else if (tcp_in_slow_start(tp)){
		/* Use reno's slow start */
		tcp_slow_start(tp, acked);
	}
}

static struct tcp_congestion_ops tcp_sunset __read_mostly = {
	.init		= tcp_sunset_init,
	.ssthresh	= tcp_newvegas_ssthresh,
	.undo_cwnd	= tcp_reno_undo_cwnd,
	.cong_avoid	= tcp_sunset_cong_avoid,
	.pkts_acked	= tcp_sunset_pkts_acked,
	.set_state	= tcp_sunset_state,
	.cwnd_event	= tcp_sunset_cwnd_event,
	.owner		= THIS_MODULE,
	.name		= "sunset",
};

static int __init tcp_sunset_register(void)
{
	BUILD_BUG_ON(sizeof(struct sunset) > ICSK_CA_PRIV_SIZE);
	tcp_register_congestion_control(&tcp_sunset);
	return 0;
}

static void __exit tcp_sunset_unregister(void)
{
	tcp_unregister_congestion_control(&tcp_sunset);
}

module_init(tcp_sunset_register);
module_exit(tcp_sunset_unregister);

MODULE_AUTHOR("M&M");
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("TCP Sunset");




