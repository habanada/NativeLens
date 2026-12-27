// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Selahattin Erkoc
using System.Collections.Immutable;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;

namespace NativeLens.NetJson;

// Readable names for the handles of one assembly's metadata: "Namespace.Type::Method".
sealed class Names
{
    const int MaxDepth = 32;
    readonly MetadataReader _md;
    int _depth;

    public Names(MetadataReader md) => _md = md;

    // Damaged metadata can contain cycles (a type that is its own declaring type or resolution scope). Every recursive
    // lookup counts its depth; a cycle ends as a BadImageFormatException instead of a stack overflow.
    void Enter()
    {
        if (++_depth > MaxDepth)
        {
            _depth--;
            throw new BadImageFormatException("The metadata names nest too deeply (a cycle in the tables)");
        }
    }

    public string TypeDef(TypeDefinitionHandle handle)
    {
        if (handle.IsNil) return "<nil>";
        Enter();
        try
        {
            var def = _md.GetTypeDefinition(handle);
            var name = _md.GetString(def.Name);
            var declaring = def.GetDeclaringType();
            if (!declaring.IsNil)
                return TypeDef(declaring) + "+" + name;
            var ns = _md.GetString(def.Namespace);
            return ns.Length == 0 ? name : ns + "." + name;
        }
        finally
        {
            _depth--;
        }
    }

    public string TypeRef(TypeReferenceHandle handle)
    {
        if (handle.IsNil) return "<nil>";
        Enter();
        try
        {
            var reference = _md.GetTypeReference(handle);
            var name = _md.GetString(reference.Name);
            if (reference.ResolutionScope.Kind == HandleKind.TypeReference)
                return TypeRef((TypeReferenceHandle)reference.ResolutionScope) + "+" + name;
            var ns = _md.GetString(reference.Namespace);
            return ns.Length == 0 ? name : ns + "." + name;
        }
        finally
        {
            _depth--;
        }
    }

    public string TypeOf(EntityHandle handle)
    {
        try
        {
            return TypeOfCore(handle);
        }
        catch (InvalidCastException e)
        {
            throw new BadImageFormatException("invalid type token", e);
        }
    }

    string TypeOfCore(EntityHandle handle)
    {
        Enter();
        try
        {
            return TypeOfBody(handle);
        }
        finally
        {
            _depth--;
        }
    }

    string TypeOfBody(EntityHandle handle)
    {
        switch (handle.Kind)
        {
            case HandleKind.TypeDefinition: return TypeDef((TypeDefinitionHandle)handle);
            case HandleKind.TypeReference: return TypeRef((TypeReferenceHandle)handle);
            case HandleKind.TypeSpecification:
                // only the common case: a generic instance of a class or value type
                var blob = _md.GetBlobReader(_md.GetTypeSpecification((TypeSpecificationHandle)handle).Signature);
                if (blob.RemainingBytes > 2 && blob.ReadByte() == 0x15)
                {
                    blob.ReadByte();
                    return TypeOf(blob.ReadTypeHandle());
                }
                return "<type specification>";
            case HandleKind.ModuleReference:
                return "<module " + _md.GetString(_md.GetModuleReference((ModuleReferenceHandle)handle).Name) + ">";
            case HandleKind.MethodDefinition:
                return TypeDef(_md.GetMethodDefinition((MethodDefinitionHandle)handle).GetDeclaringType());
            default: return "<" + handle.Kind + ">";
        }
    }

    // Type and member name of a call target or field; type is "" when it cannot be resolved.
    public (string Type, string Method) Method(EntityHandle handle)
    {
        try
        {
            return MethodCore(handle);
        }
        catch (InvalidCastException e)
        {
            throw new BadImageFormatException("invalid member token", e);
        }
    }

    (string Type, string Method) MethodCore(EntityHandle handle)
    {
        if (handle.IsNil) return ("", "<nil>");
        Enter();
        try
        {
            return MethodBody(handle);
        }
        finally
        {
            _depth--;
        }
    }

    (string Type, string Method) MethodBody(EntityHandle handle)
    {
        switch (handle.Kind)
        {
            case HandleKind.MethodDefinition:
                var def = _md.GetMethodDefinition((MethodDefinitionHandle)handle);
                return (TypeDef(def.GetDeclaringType()), _md.GetString(def.Name));
            case HandleKind.FieldDefinition:
                var field = _md.GetFieldDefinition((FieldDefinitionHandle)handle);
                return (TypeDef(field.GetDeclaringType()), _md.GetString(field.Name));
            case HandleKind.MemberReference:
                var member = _md.GetMemberReference((MemberReferenceHandle)handle);
                return (TypeOf(member.Parent), _md.GetString(member.Name));
            case HandleKind.MethodSpecification:
                return Method(_md.GetMethodSpecification((MethodSpecificationHandle)handle).Method);
            default:
                return ("", "<" + handle.Kind + ">");
        }
    }

    // Text of any token operand of an instruction.
    public string Operand(EntityHandle handle)
    {
        if (handle.IsNil) return "<nil>";
        switch (handle.Kind)
        {
            case HandleKind.TypeDefinition:
            case HandleKind.TypeReference:
            case HandleKind.TypeSpecification:
                return TypeOf(handle);
            case HandleKind.StandaloneSignature:
                return "<signature " + Token(handle) + ">";
            default:
                var (type, member) = Method(handle);
                return type.Length == 0 ? member : type + "::" + member;
        }
    }

    public static string Token(EntityHandle handle) => "0x" + MetadataTokens.GetToken(handle).ToString("X8");
    public static string Token(MethodDefinitionHandle handle) => Token((EntityHandle)handle);
}

// Type names of a signature as text (int, string, byte[], Namespace.Type, ...).
sealed class TypeNameProvider : ISignatureTypeProvider<string, object?>
{
    readonly Names _names;

    public TypeNameProvider(Names names) => _names = names;

    public string GetPrimitiveType(PrimitiveTypeCode typeCode) => typeCode switch
    {
        PrimitiveTypeCode.Boolean => "bool",
        PrimitiveTypeCode.Char => "char",
        PrimitiveTypeCode.SByte => "sbyte",
        PrimitiveTypeCode.Byte => "byte",
        PrimitiveTypeCode.Int16 => "short",
        PrimitiveTypeCode.UInt16 => "ushort",
        PrimitiveTypeCode.Int32 => "int",
        PrimitiveTypeCode.UInt32 => "uint",
        PrimitiveTypeCode.Int64 => "long",
        PrimitiveTypeCode.UInt64 => "ulong",
        PrimitiveTypeCode.Single => "float",
        PrimitiveTypeCode.Double => "double",
        PrimitiveTypeCode.String => "string",
        PrimitiveTypeCode.Object => "object",
        PrimitiveTypeCode.IntPtr => "nint",
        PrimitiveTypeCode.UIntPtr => "nuint",
        PrimitiveTypeCode.Void => "void",
        _ => typeCode.ToString()
    };

    public string GetTypeFromDefinition(MetadataReader reader, TypeDefinitionHandle handle, byte rawTypeKind) => _names.TypeDef(handle);
    public string GetTypeFromReference(MetadataReader reader, TypeReferenceHandle handle, byte rawTypeKind) => _names.TypeRef(handle);
    public string GetTypeFromSpecification(MetadataReader reader, object? genericContext, TypeSpecificationHandle handle, byte rawTypeKind) => _names.TypeOf(handle);
    public string GetSZArrayType(string elementType) => elementType + "[]";
    public string GetArrayType(string elementType, ArrayShape shape) => elementType + "[" + new string(',', Math.Max(shape.Rank - 1, 0)) + "]";
    public string GetByReferenceType(string elementType) => elementType + "&";
    public string GetPointerType(string elementType) => elementType + "*";
    public string GetPinnedType(string elementType) => elementType;
    public string GetModifiedType(string modifier, string unmodifiedType, bool isRequired) => unmodifiedType;
    public string GetGenericInstantiation(string genericType, ImmutableArray<string> typeArguments) => genericType + "<" + string.Join(",", typeArguments) + ">";
    public string GetGenericMethodParameter(object? genericContext, int index) => "!!" + index;
    public string GetGenericTypeParameter(object? genericContext, int index) => "!" + index;
    public string GetFunctionPointerType(MethodSignature<string> signature) => "fnptr";
}
