using System;
using System.Drawing;
using System.Collections.Concurrent;
class Tests
{
    static byte[] P(int k, int x, int y)
    {
        var b = new byte[9];
        b[0] = (byte)k;
        Buffer.BlockCopy(new int[] { x, y }, 0, b, 1, 8);
        return b;
    }
    static void Main()
    {
        int count = 0;
        var rnd = new Random(1);
        foreach (int sign in new int[] { 1, -1 })
        {
            for (int i = 0; i < 50000; i++)
            {
                var anchor = new Point(rnd.Next(-2000, 2000), rnd.Next(-1000, 1000));
                int dx = sign * rnd.Next(0, 50), dy = sign * rnd.Next(0, 50);
                var p = Bridge.Motion(anchor, anchor.X + dx, anchor.Y + dy);
                if (p.X != dx || p.Y != dy)
                    throw new Exception();
                count++;
            }
        }
        var q = new BlockingCollection<byte[]>();
        byte[] saved = null;
        foreach (var n in new int[] { 10, 12, 9, 7, 6, 4, 2, 1, -1, -2 })
            q.Add(P(3, n, 0));
        q.Add(P(4, 2, 0));
        q.Add(P(3, 4, 5));
        q.Add(P(5, 65, 0));
        q.Add(P(2, 0, 0));
        foreach (var expected in new[] { P(3, 51, 0), P(3, -3, 0), P(4, 2, 0), P(3, 4, 5), P(5, 65, 0),
                                         P(2, 0, 0) })
        {
            var got = Bridge.Next(q, ref saved);
            if (!System.Linq.Enumerable.SequenceEqual(expected, got))
                throw new Exception();
        }
        Console.WriteLine("PASS " + count + " deltas, direction reversal, button/key and return ordering");
    }
}
