using System.Buffers.Binary;
using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

Console.OutputEncoding = Encoding.UTF8;
try
{
    switch (args)
    {
        case ["build", var input, var output, var bits, var hashes]:
            var filter = new Filter(ParseInteger(bits), ParseInteger(hashes));
            foreach (var key in File.ReadLines(input))
                filter.Add(key);
            filter.Save(output);
            Write(filter.Statistics());
            break;
        case ["info", var path]:
            Write(Filter.Load(path).Statistics());
            break;
        case ["check", var path, var input]:
            var loaded = Filter.Load(path);
            foreach (var key in File.ReadLines(input))
                Write(new { key, mightContain = loaded.Contains(key) });
            break;
        case ["--help"]:
        case ["-h"]:
            Help();
            break;
        default:
            Help();
            return 2;
    }
    return 0;
}
catch (Exception error) when (error is IOException or UnauthorizedAccessException or
                              InvalidDataException or ArgumentException or OverflowException)
{
    Console.Error.WriteLine($"Ошибка фильтра — {error.Message}");
    return 1;
}

static void Help()
{
    Console.WriteLine("dotnet run -- build keys.txt filter.blm <биты> <хеши>");
    Console.WriteLine("dotnet run -- check filter.blm query.txt");
    Console.WriteLine("dotnet run -- info filter.blm");
}

static int ParseInteger(string value) =>
    int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out var number)
        ? number : throw new ArgumentException("Размер и число хешей должны быть целыми числами.");

static void Write<T>(T value) => Console.WriteLine(JsonSerializer.Serialize(value, JsonSerializerOptions.Web));

sealed record FilterInfo(int Bits, int Hashes, long InputLines, double FillRatio);

sealed class Filter
{
    private const uint Magic = 0x314d4c42; // BLM1
    private readonly byte[] bits;
    private readonly int count;
    private readonly int hashes;
    private long lines;

    public Filter(int count, int hashes)
    {
        if (count is < 256 or > (1 << 27) || !BitOperations.IsPow2(count) || hashes is < 1 or > 32)
            throw new InvalidDataException("Число битов должно быть степенью двойки от 256 до 134217728. Число хешей — от 1 до 32.");
        this.count = count;
        this.hashes = hashes;
        bits = new byte[count / 8];
    }

    public void Add(string value)
    {
        var (start, step) = Hash(value);
        for (var index = 0; index < hashes; index++)
        {
            var bit = Index(start, step, index);
            bits[bit / 8] |= (byte)(1 << (bit % 8));
        }
        lines = checked(lines + 1);
    }

    public bool Contains(string value)
    {
        var (start, step) = Hash(value);
        for (var index = 0; index < hashes; index++)
        {
            var bit = Index(start, step, index);
            if ((bits[bit / 8] & (1 << (bit % 8))) == 0)
                return false;
        }
        return true;
    }

    public FilterInfo Statistics() =>
        new(count, hashes, lines, bits.Sum(value => BitOperations.PopCount((uint)value)) / (double)count);

    public void Save(string path)
    {
        var target = Path.GetFullPath(path);
        var temporary = target + $".{Guid.NewGuid():N}.tmp";
        var created = false;
        try
        {
            using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write))
            {
                created = true;
                using var output = new BinaryWriter(stream);
                var header = new byte[20];
                BinaryPrimitives.WriteUInt32LittleEndian(header, Magic);
                BinaryPrimitives.WriteInt32LittleEndian(header.AsSpan(4), count);
                BinaryPrimitives.WriteInt32LittleEndian(header.AsSpan(8), hashes);
                BinaryPrimitives.WriteInt64LittleEndian(header.AsSpan(12), lines);
                output.Write(header);
                output.Write(bits);
                output.Write(Digest(header, bits));
            }
            File.Move(temporary, target);
        }
        finally
        {
            if (created)
                File.Delete(temporary);
        }
    }

    public static Filter Load(string path)
    {
        using var input = File.OpenRead(path);
        var header = new byte[20];
        input.ReadExactly(header);
        if (BinaryPrimitives.ReadUInt32LittleEndian(header) != Magic)
            throw new InvalidDataException("Неизвестный формат файла.");
        var filter = new Filter(BinaryPrimitives.ReadInt32LittleEndian(header.AsSpan(4)),
                                BinaryPrimitives.ReadInt32LittleEndian(header.AsSpan(8)));
        filter.lines = BinaryPrimitives.ReadInt64LittleEndian(header.AsSpan(12));
        if (filter.lines < 0 || input.Length != header.Length + filter.bits.Length + 32L)
            throw new InvalidDataException("Некорректный заголовок фильтра.");
        input.ReadExactly(filter.bits);
        var expected = new byte[32];
        input.ReadExactly(expected);
        if (!Digest(header, filter.bits).AsSpan().SequenceEqual(expected))
            throw new InvalidDataException("Контрольная сумма файла не совпадает.");
        return filter;
    }

    private static (ulong Start, ulong Step) Hash(string value)
    {
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(value));
        return (BinaryPrimitives.ReadUInt64LittleEndian(bytes),
                BinaryPrimitives.ReadUInt64LittleEndian(bytes.AsSpan(8)) | 1UL);
    }

    private int Index(ulong start, ulong step, int index) =>
        (int)(unchecked(start + step * (ulong)index) & (ulong)(count - 1));

    private static byte[] Digest(byte[] header, byte[] payload)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData(header);
        hash.AppendData(payload);
        return hash.GetHashAndReset();
    }
}
