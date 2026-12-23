// A query log kept in memory: what the "Query Logs (Sqlite)" app does, without its database
// package. For tests/live/technitium-live.py only.
using DnsServerCore.ApplicationCommon;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Threading.Tasks;
using TechnitiumLibrary.Net.Dns;
using TechnitiumLibrary.Net.Dns.ResourceRecords;

namespace MemLog
{
    public sealed class App : IDnsApplication, IDnsQueryLogger, IDnsQueryLogs
    {
        readonly List<DnsLogEntry> _log = new();
        public string Description => "Query log in memory (test)";
        public string? ApplicationPreferenceNote => null;
        public Task InitializeAsync(IDnsServer dnsServer, string? config) => Task.CompletedTask;
        public void Dispose() { }

        public Task InsertLogAsync(DateTime timestamp, DnsDatagram request, IPEndPoint remoteEP, DnsTransportProtocol protocol, DnsDatagram response)
        {
            DnsServerResponseType rt = response.Tag is null ? DnsServerResponseType.Recursive : (DnsServerResponseType)response.Tag;
            lock (_log)
                _log.Add(new DnsLogEntry(_log.Count + 1, timestamp, remoteEP.Address, protocol, rt, response.Metadata?.RoundTripTime, response.RCODE,
                    request.Question.Count > 0 ? request.Question[0] : null, null));
            return Task.CompletedTask;
        }

        public Task<DnsLogPage> QueryLogsAsync(long pageNumber, int entriesPerPage, bool descendingOrder, DateTime? start, DateTime? end, IPAddress? clientIpAddress, DnsTransportProtocol? protocol, DnsServerResponseType? responseType, DnsResponseCode? rcode, string? qname, DnsResourceRecordType? qtype, DnsClass? qclass)
        {
            lock (_log)
            {
                IEnumerable<DnsLogEntry> e = descendingOrder ? Enumerable.Reverse(_log) : _log;
                return Task.FromResult(new DnsLogPage(pageNumber, 1, _log.Count, e.Skip((int)(pageNumber - 1) * entriesPerPage).Take(entriesPerPage).ToList()));
            }
        }
    }
}
