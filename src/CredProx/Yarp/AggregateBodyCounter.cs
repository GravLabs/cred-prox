namespace CredProx;

/// <summary>
/// The instance-wide count of measured request bytes in flight. The per-stream body
/// cap bounds one body; without this counter N concurrent measured bodies each just
/// under the cap are all held at once. One singleton per host, taken from the request
/// services at measure time; internal because it is a host-internal seam, not API.
/// </summary>
internal sealed class AggregateBodyCounter
{
    private long _inFlight;

    /// <summary>
    /// Reserves <paramref name="bytes"/> measured bytes against
    /// <paramref name="maxBytes"/>; false when the reservation would cross the
    /// aggregate bound (the caller answers its overrun without inspecting shapes).
    /// </summary>
    public bool TryAdd(long bytes, long maxBytes)
    {
        while (true)
        {
            var current = Volatile.Read(ref _inFlight);
            if (current + bytes > maxBytes)
            {
                return false;
            }

            if (Interlocked.CompareExchange(ref _inFlight, current + bytes, current) == current)
            {
                return true;
            }
        }
    }

    /// <summary>Releases reserved bytes when the measured body leaves the request.</summary>
    public void Release(long bytes) => Interlocked.Add(ref _inFlight, -bytes);
}